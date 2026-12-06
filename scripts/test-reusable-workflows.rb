require "json"
require "open3"
require "tmpdir"
require "yaml"

ROOT = File.expand_path("..", __dir__)
WORKFLOWS_DIR = File.join(ROOT, ".github/workflows")
ACTIONS_DIR = File.join(ROOT, ".github/actions")
TEMPLATES_DIR = File.join(ROOT, "workflow-templates")

EXPECTED_REUSABLES = %w[
  reusable-lean-guard-ci.yml
  reusable-node-pnpm-ci.yml
  reusable-python-ci.yml
  reusable-release-boundary.yml
  reusable-swift-ci.yml
].freeze

DEFAULT_SELF_HOSTED_LABELS = %w[self-hosted macOS ARM64 light ci-pool].freeze
HOSTED_RUNNER_RE = /\b(?:ubuntu|macos|windows)-(?:latest|[0-9]+(?:\.[0-9]+)?)\b/i
PINNED_ACTION_RE = /\A[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}\z/
# Job-level reusable-workflow calls use multi-segment paths
# (owner/repo/.github/workflows/<file>@<sha>), so they need their own pin
# pattern; local calls (./.github/workflows/...) carry no remote ref.
PINNED_REUSABLE_RE = /\A[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+@[0-9a-f]{40}\z/
LOCAL_USES_PREFIX = "./"
MAIN_SHA_KEY_EXPR = "github.ref == 'refs/heads/main' && github.sha || github.ref"
MAIN_CANCEL_EXPR = "${{ github.ref != 'refs/heads/main' }}"

def assert_true(cond, message)
  abort "CONTRACT FAILURE: #{message}" unless cond
end

# A concurrency group is SHA-keyed on main only if the mandated
# MAIN_SHA_KEY_EXPR actually evaluates there. A bare substring test on the
# raw group string cannot prove that: the substring can be smuggled as
# literal text outside any ${{ }} expression (a static group spelling the
# expression verbatim, or a ref-keyed expression followed by the expression
# as dead literal text). In every smuggled shape the evaluated group is
# constant across main commits, so pending main runs coalesce/evict and a
# main verification run can be silently dropped -- the exact loss the
# SHA-keyed concurrency gate exists to close. The helper therefore
# requires the substring inside a ${{ }} expression, with single-quoted
# string literals stripped from both sides (the mandated expression itself
# contains one) so it must occur as evaluated expression code, not as inert
# text -- including the defence-in-depth case of the substring carried only
# as string-literal content inside an expression. A group with no
# expression at all, or with the substring only outside expressions /
# inside string literals, fails. (Residual limit, same as every substring
# check in this audit: a semantically dead branch inside an expression is
# not distinguishable without a full expression evaluator.)
def concurrency_group_sha_keyed?(group)
  strip_literals = ->(text) { text.gsub(/'(?:[^']|'')*'/, "") }
  canonical = strip_literals.call(MAIN_SHA_KEY_EXPR)
  group.to_s.scan(/\$\{\{(.*?)\}\}/m).flatten.any? do |expr|
    strip_literals.call(expr).include?(canonical)
  end
end

def workflow_on(doc)
  doc.fetch("on") { doc.fetch(true) }
end

def workflow_inputs(doc)
  workflow_on(doc).fetch("workflow_call").fetch("inputs")
end

# Structural (workflow/job/step/action) keys are matched by GitHub Actions
# case-insensitively, but every gate below looked them up case-sensitively.
# A template spelling `Container:`, `Uses:`, `Steps:`, `Concurrency:`,
# `Env:` or `Run:` therefore executed unpinned images, unpinned actions,
# main-cancelling concurrency and unscreened interpolation while this
# audit saw none of those keys. Case-variant structural keys are now
# rejected outright. Only structural levels are checked: keys inside
# `env:` (var names), `with:` (action input names) and `on:` input
# definitions keep their legitimate casing.
WORKFLOW_STRUCTURAL_KEYS = %w[on env permissions concurrency jobs name defaults].freeze
JOB_STRUCTURAL_KEYS = %w[
  permissions concurrency uses env container services steps runs-on runs-on-group strategy
  needs defaults timeout-minutes if name environment outputs secrets with
  continue-on-error
].freeze
STEP_STRUCTURAL_KEYS = %w[
  uses run env with name id if shell working-directory continue-on-error
  timeout-minutes args entrypoint
].freeze
COMPOSITE_STRUCTURAL_KEYS = %w[name description runs inputs outputs branding].freeze
COMPOSITE_RUNS_STRUCTURAL_KEYS = %w[using steps pre post main image args entrypoint].freeze

def case_variant_errors(label, node, canonical, context)
  return [] unless node.is_a?(Hash)

  node.keys.filter_map do |key|
    next unless key.is_a?(String) && canonical.include?(key.downcase) && key != key.downcase

    "#{label}: #{context} key #{key.inspect} must use canonical lowercase #{key.downcase.inspect} (case-variant structural keys bypass the case-sensitive audit gates)"
  end
end

# Nested `defaults:` mappings (`defaults.run.shell` / `working-directory`)
# are structural too, but were outside the case-variant check above, so
# `defaults: {Run: {Shell: ...}}` evaded both the case gate and the shell
# gate below while GitHub honored the nested keys case-insensitively.
DEFAULTS_STRUCTURAL_KEYS = %w[run].freeze
DEFAULTS_RUN_STRUCTURAL_KEYS = %w[shell working-directory].freeze

# Safely extract `defaults.run.shell` without raising when an intermediate
# level is not a mapping (malformed shapes are rejected by other gates).
def defaults_run_shell(node)
  defaults = node.is_a?(Hash) ? node["defaults"] : nil
  run = defaults.is_a?(Hash) ? defaults["run"] : nil
  run.is_a?(Hash) ? run["shell"] : nil
end

# Safely extract `defaults.run.working-directory` without raising when an
# intermediate level is not a mapping (malformed shapes are rejected by
# other gates).
def defaults_run_working_directory(node)
  defaults = node.is_a?(Hash) ? node["defaults"] : nil
  run = defaults.is_a?(Hash) ? defaults["run"] : nil
  run.is_a?(Hash) ? run["working-directory"] : nil
end

def defaults_case_variant_errors(label, node, context)
  defaults = node.is_a?(Hash) ? node["defaults"] : nil
  run = defaults.is_a?(Hash) ? defaults["run"] : nil
  case_variant_errors(label, defaults, DEFAULTS_STRUCTURAL_KEYS, "#{context} defaults") +
    case_variant_errors(label, run, DEFAULTS_RUN_STRUCTURAL_KEYS, "#{context} defaults.run")
end

# `shell:` selects the interpreter/command the runner uses to launch a step's
# `run:` script, and is evaluated before any validating run script can screen
# it. Caller-controlled shell interpolation (`shell: ${{ inputs.shell }}` or
# `${{ matrix.shell }}`) therefore chooses the launch command unscreened, the
# same pre-execution hole already banned for top/job/step env. Static shells
# (`bash`, `bash -e {0}`) stay legitimate; only ${{ }} interpolation is banned.
# `working-directory:` is deliberately not banned: existing reusable
# workflows wire it to inputs/github.workspace by design.
def shell_interpolation_errors(label, shell_value, context)
  return [] unless shell_value.to_s.include?("${{")

  ["#{label}: #{context} shell must not interpolate unvalidated ${{ }} expressions (caller-controlled shell selects the interpreter/command that launches the step)"]
end

# `working-directory:` selects the directory the runner uses to launch a
# step's `run:` script (and, via `defaults.run`, every run step in the
# job/workflow), and is evaluated before any validating run script can
# screen it. Caller/matrix-controlled interpolation
# (`working-directory: ${{ matrix.wd }}`, `${{ inputs.wd }}` at step level,
# `${{ github.event... }}`, `${{ format(...) }}`) therefore chooses the
# execution directory unscreened -- the same pre-execution hole already
# banned for `shell:`, one field over. On the shared self-hosted pool an
# absolute path or `../` traversal runs the step inside a sibling job's
# workspace or runner-temp, reading its files and writing its caches.
# Static paths stay legitimate, as do the sanctioned workspace/runner-temp
# expressions every shared reusable already uses (`${{ github.workspace }}`,
# `${{ runner.temp }}`, including workspace-relative compositions such as
# `${{ github.workspace }}/sub`). Step-level working-directory additionally
# bans `${{ inputs.* }}` (no shared step needs it, and no validating
# script consumes a step-level value); only at `defaults.run` level is the
# sanctioned `${{ inputs.working-directory }}` form kept, whose input
# default every shared reusable pins to "." and whose consuming scripts
# (e.g. resolve-pnpm) validate the value, mirroring the sanctioned
# fromJSON(inputs.runs-on) runs-on exception below.
SANCTIONED_STEP_WORKING_DIRECTORY_EXPRS = [
  "${{ github.workspace }}",
  "${{ runner.temp }}"
].freeze
SANCTIONED_DEFAULTS_WORKING_DIRECTORY_EXPRS = (
  SANCTIONED_STEP_WORKING_DIRECTORY_EXPRS + ["${{ inputs.working-directory }}"]
).freeze

def working_directory_interpolation_errors(label, wd_value, allowed_exprs, context)
  flagged = collect_strings(wd_value).any? do |s|
    stripped = allowed_exprs.reduce(s.to_s) { |acc, expr| acc.gsub(expr, "") }
    stripped.include?("${{")
  end
  return [] unless flagged

  ["#{label}: #{context} working-directory must not interpolate unvalidated ${{ }} expressions (caller-controlled working-directory selects the directory that launches the step, before any validating run script can screen it)"]
end

# Action `with:` inputs that name a filesystem destination (`path:`,
# `dest:`, `cache-local-path:`, `tool-dir:`, `tool-bin-dir:`,
# `working-directory:`, `uv-venv:`, `node-version-file:`,
# `python-version-file:`, `package_json_file:`, `context:`,
# `dockerfile:`, `cache-from:`, `cache-to:`, `file:`, `outputs:`,
# `secret-files:`, `tags:`, `build-args:`, `build-contexts:`,
# `go-version-file:`, `jdkfile:`, `global-json-file:`, `images:`,
# `bake-file:`, `package-json-file:`, `cache_local_path:`,
# `version-file:`, `settings-path:`, `cache-directory:`, `files:`,
# `asset_path:`, `name:`, `pattern:`, `repository:`, `run-id:`,
# `body_path:`, `body-path:`, `tag_name:`, `target_commitish:`,
# `issue-number:`, `upload_url:`, `builder:`, `platforms:`,
# `image-ref:`, `scan-ref:`, `cache-dir:`, `docker-host:`, `sbom:`,
# `vex:`, `config:`, `output:`, `template:`, `trivy-config:`,
# `input:`, `tf-vars:`, `trivyignores:`, `ignore-policy:`,
# `skip-dirs:`, `skip-files:`, `artifact-name:`, `sarif_file:`,
# `sarif-file:`, `upload:`, `category:`, `checkout_path:`,
# `body-file:`, `docker-image:`, `target-file:`, `command:`,
# `args:`, `push:`, `load:`, `pull:`, `provenance:`, `attests:`,
# `skip-db-update:`, `skip-java-db-update:`, `skip-policy-update:`,
# `output-format:`, `only-fixed:`, `image-digest:`,
# `if-no-files-found:`, `driver-opts:`, `buildkitd-flags:`,
# `buildkitd-config:`, `buildkitd-config-inline:`, `mirror:`) or a
# network destination (`registry-url:`, `registry:`,
# `endpoint:`,
# `source-url:`, `github-api-url:`) are evaluated by
# the runner before
# the action process starts, with no chance for a validating run:
# script to screen the value -- the same pre-action hole already
# banned for step env on uses: steps and for checkout's own `path:`
# (which is forbidden outright there because no checkout needs it),
# one field over. A caller/matrix-selected destination
# (`working-directory: ${{ inputs.wd }}` on setup-uv, which installs
# there; `uv-venv: ${{ inputs.venv }}`; `node-version-file:` /
# `python-version-file:` selecting which manifest the setup action
# reads; `package_json_file: ${{ inputs.pkg }}` on pnpm/action-setup;
# `registry-url: ${{ inputs.registry }}` on setup-node redirecting
# package resolution to a caller mirror whose tarballs the runner
# then installs and executes) therefore makes the action
# restore/save/install/read outside the job workspace on the shared
# self-hosted pool while this audit saw only benign wiring. The
# eleven original names were the common spellings, not the whole
# class: the same template spelling `context: ${{ inputs.ctx }}`
# (docker/build-push-action selects the build-context directory the
# builder reads), `dockerfile: ${{ inputs.df }}` (selects the
# Dockerfile whose RUN instructions the builder then executes -- a
# code-bearing destination, one input name over from github-script's
# `script:`), `cache-to: type=local,dest=${{ inputs.dest }}` or
# `cache-from: ${{ inputs.src }}` (buildx cache storage the builder
# writes/reads) passed with zero errors while the runner built from
# caller-selected files outside the job workspace. Keys are
# matched case-insensitively (action input names are case-insensitive,
# exactly like the checkout keys above). Static destinations stay
# legitimate, as do the sanctioned workspace / runner-temp /
# inputs.working-directory compositions every shared reusable already
# uses (`${{ runner.temp }}/uv-cache`, `${{ inputs.working-directory
# }}/.build`, including multiline cache paths whose every line is
# sanctioned) -- the same sanctioned set as defaults.run
# working-directory, whose input default the per-workflow contracts
# pin to ".". No shared reusable needs an expression-selected
# version-file, package_json_file (the node reusable hardcodes the
# `__resolved_by_workflow__` sentinel), registry-url or docker build
# destination, so those keys hold to the same sanctioned set rather
# than an outright ban. The docker spellings were the common names,
# not the whole class either: docker/build-push-action's Dockerfile
# selector is `file:` (its action.yml documents it as "dockerfile
# (shown as file)"), so `file: ${{ inputs.df }}` executed a
# caller-selected Dockerfile whose RUN instructions built the image,
# one input name over from the already-gated dockerfile:; its
# `outputs:` (type=local,dest=... build output destinations) and
# `secret-files:` (key=filename files the builder reads and exposes
# to the build) are the same buildx filesystem destinations as the
# already-gated cache-to:/cache-from:, one input name over again;
# and docker/login-action's registry server address is `registry:`,
# one input name over from setup-node's already-gated registry-url:
# (`registry: ${{ inputs.registry }}` redirects docker login -- and
# the credentials it writes to the docker client config -- to a
# caller-chosen registry). All four now hold to the same sanctioned
# set; keys stay matched case-insensitively and the shared function
# already covers job-level reusable-call with: and composite steps.
# The build-push spellings were still not exhausted: its `tags:` input
# names the image references the builder pushes (a caller-selected
# registry/repository prefix pushes the built image -- with the job's
# docker credentials -- to a caller-chosen registry, one input name
# over from the already-gated registry:), its `build-args:` input is
# KEY=value lines the builder injects into the build environment,
# where Dockerfile RUN instructions expand them -- a code-bearing
# destination one input name over from the already-gated dockerfile:
# -- and its `build-contexts:` input is name=path pairs naming the
# additional build contexts the builder reads, one input name over
# from the already-gated context:. All three passed this audit with
# zero errors while the runner built from caller-selected files and
# pushed to a caller-chosen registry on the shared self-hosted pool.
# All three now hold to the same sanctioned set; keys stay matched
# case-insensitively and the shared function already covers job-level
# reusable-call with: and composite steps.
# The file-selecting and image-reference spellings were still not
# exhausted either: actions/setup-go's `go-version-file:`, actions/
# setup-java's `jdkfile:` and actions/setup-dotnet's `global-json-file:`
# name the manifest files those setup actions read from the runner
# filesystem to resolve the toolchain to install (the exact analogue of
# the already-gated node-version-file:/python-version-file: pair, one
# input name over), docker/metadata-action's `images:` names the image
# references the builder tags and pushes (the exact analogue of tags:/
# registry:, one input name over) and its `bake-file:` names the Bake
# file the builder reads for build targets (the exact analogue of
# dockerfile:/file:, one input name over), and docker/setup-buildx-
# action's `endpoint:` names the BuildKit endpoint the builder connects
# to (a network destination one input name over from registry-url:).
# All six passed this audit with zero errors while the runner read
# caller-selected manifests, tagged/pushed to caller-chosen image
# references and connected to a caller-chosen builder endpoint on the
# shared self-hosted pool. All six now hold to the same sanctioned set;
# keys stay matched case-insensitively and the shared function already
# covers job-level reusable-call with: and composite steps.
# The setup-action spellings were still not exhausted either, and
# two of them are separator twins of already-gated keys: actions/
# setup-node spells its manifest input `package-json-file:` (hyphens)
# where pnpm/action-setup spells the same input `package_json_file:`
# (underscores, gated above), so `package-json-file: ${{ inputs.pkg }}`
# read a caller-selected manifest while this audit saw only the
# underscore twin; pnpm/action-setup in turn spells its cache
# directory `cache_local_path:` (underscores) where astral-sh/setup-
# uv spells the same input `cache-local-path:` (hyphens, gated
# above), so `cache_local_path: ${{ inputs.cache }}` wrote the
# pnpm cache to a caller-selected directory on the shared self-hosted
# pool. The remaining setup/registry spellings are one input name
# over from gated analogues: astral-sh/setup-uv's `version-file:`
# selects the version manifest it reads to resolve the toolchain
# (analogue of node-version-file:/python-version-file:/go-version-
# file:), actions/setup-java's `settings-path:` names the settings.xml
# the action reads and writes (including the Maven server credentials
# it embeds), actions/setup-dotnet's `cache-directory:` names the
# NuGet cache directory it restores/saves (analogue of cache-local-
# path:) and its `source-url:` names the NuGet feed it restores from
# (a network destination, analogue of registry-url:), and actions/
# create-github-app-token's `github-api-url:` names the GitHub API
# host the app installation token -- minted from the app private key
# -- is requested from (a network destination, analogue of checkout's
# already-gated github-server-url: and setup-buildx's endpoint:). The
# release/artifact spellings are the same resource-selection hole one
# action over: softprops/action-gh-release's `files:` glob names the
# workspace files uploaded as release assets, actions/upload-release-
# asset's `asset_path:` names the file uploaded as a release asset
# (analogue of file:), and actions/download-artifact's `name:`/
# `pattern:` select the artifacts downloaded, its `repository:`/
# `run-id:` select a foreign repository/run to download them from
# (the exact analogue of checkout's already-banned repository: code-
# source substitution, one action over) -- all evaluated before the
# action process starts, with no chance for a validating run: script
# to screen the selected resources. All thirteen passed this audit
# with zero errors while the runner read caller-selected manifests
# and settings, restored from caller-chosen feeds and API hosts,
# uploaded caller-selected files as release assets and downloaded
# caller-selected artifacts from caller-chosen repositories on the
# shared self-hosted pool. All thirteen now hold to the same
# sanctioned set; keys stay matched case-insensitively and the shared
# function already covers job-level reusable-call with: and composite
# steps. The release/comment spellings are the same resource-selection
# and file-read holes one action over: softprops/action-gh-release's
# `body_path:` names the file whose contents become the release notes
# (the exact analogue of the already-gated version-file family, one
# input name over), peter-evans/create-or-update-comment's
# `body-path:` is its separator twin (hyphen where gh-release spells
# `body_path:` with underscores, the same twin class as package-json-
# file/package_json_file above), and `body_path: ${{ inputs.notes }}`
# reads a caller-selected runner file and publishes its contents as
# the release body on the shared self-hosted pool; gh-release's
# `tag_name:` selects the release the asset upload targets (the
# exact analogue of download-artifact's already-gated `name:`/
# `pattern:`) and its `target_commitish:` selects the target commit
# (the exact analogue of checkout's already-banned `ref:` revision
# selection), while create-or-update-comment's `issue-number:` selects
# the issue/PR the comment lands on (the exact analogue of
# download-artifact's already-gated `run-id:`); actions/upload-release-
# asset's `upload_url:` names the release-asset upload URL the asset
# is POSTed to (a network destination one input name over from
# github-api-url:/source-url:), and docker/build-push-action's
# `builder:` names the BuildKit builder the build runs on (the exact
# analogue of setup-buildx's already-gated `endpoint:`) and its
# `platforms:` names the target platforms the builder builds for
# (the analogue of tags:/images: image-reference selection). All eight
# passed this audit with zero errors while the runner read
# caller-selected files and published them as release notes, targeted
# caller-chosen releases/commits/issues, redirected the asset upload
# to a caller URL, and built on a caller-chosen builder for
# caller-chosen platforms. All eight now hold to the same sanctioned
# set; keys stay matched case-insensitively and the shared function
# already covers job-level reusable-call with: and composite steps.
# The toolchain-download, build-execution and
# resource-selection spellings are the same holes one action over
# again, and several are singular/underscore neighbours of gated
# keys. actions/setup-go's `go-download-base-url:` names the base URL
# the setup action downloads the Go toolchain tarball from -- a
# network destination one input name over from the already-gated
# registry-url:/source-url:, and the downloaded toolchain is
# executed, so a caller mirror whose tarballs the runner installs is
# the registry-url hole on the Go toolchain. sigstore/cosign-
# installer's `install-dir:` names the directory the cosign binary
# is installed to (an install destination one input name over from
# the already-gated tool-dir:/tool-bin-dir:). docker/build-push-
# action's `target:` names the Dockerfile stage the builder builds
# -- which stage's RUN instructions execute, a code-bearing
# destination one input name over from the already-gated
# dockerfile:/file: -- and its `network:` names the networking mode
# for the build's RUN instructions (host network hands the build
# the runner's own network, a network destination one input name
# over from the already-gated endpoint:). docker/setup-buildx-
# action's `driver:` names the BuildKit builder driver the build
# runs under (the exact analogue of build-push's already-gated
# builder:), and docker/metadata-action's `flavor:` sets the
# prefix/suffix applied to every generated tag (image-reference
# selection one input name over from the already-gated
# tags:/images:). peter-evans/create-pull-request's `branch:` names
# the branch the action pushes its commit to and its `base:` names
# the base branch the pull request targets -- the exact analogues of
# download-artifact's already-gated repository: (a foreign ref
# destination) and gh-release's already-gated target_commitish:
# (revision selection) -- while peter-evans/create-or-update-
# comment's `comment-id:` names the comment the action edits, the
# exact analogue of its own already-gated issue-number: (resource
# selection). actions/upload-release-asset's `asset_name:` names the
# asset the upload lands as (the singular/underscore neighbour of
# the already-gated asset_path: on the same action), and
# actions/attest's `subject-name:`/`subject-digest:` name the
# subject the attestation is generated for (the attested artifact/
# image selected, the exact analogues of download-artifact's
# already-gated name:/pattern: and run-id:). anchore/scan-action's
# `image:` names the image the scanner pulls and scans (the
# singular neighbour of the already-gated images:) and its
# `output-file:` names the report file the scanner writes (a
# filesystem destination one input name over from the already-gated
# path:/dest:). github/codeql-action/init's `config-file:` names
# the CodeQL config file the init step reads (the exact analogue of
# bake-file:/jdkfile:) and its `db-location:` names the directory
# the CodeQL database is written to (a filesystem destination one
# input name over from path:). aws-actions/configure-aws-
# credentials' `http-proxy:` names the proxy the AWS SDK routes its
# STS credential calls through (a network destination one input
# name over from the already-gated github-api-url:/endpoint: --
# every assume-role call, and the minted credentials it returns,
# transit the caller-chosen proxy). All seventeen passed this audit
# with zero errors while the runner downloaded a toolchain from a
# caller mirror, installed a binary to a caller directory, built a
# caller-selected stage under a caller-chosen network mode and
# builder driver, tagged images with caller flavor, pushed a pull
# request to a caller branch, edited a caller comment, uploaded a
# caller-named asset, attested a caller-selected subject, scanned
# a caller-chosen image, read a caller config file, wrote a caller
# database directory, and routed credential calls through a caller
# proxy on the shared self-hosted pool. All seventeen now hold to
# the same sanctioned set; keys stay matched case-insensitively and
# the shared function already covers job-level reusable-call with:
# and composite steps.
# Non-destination release wiring stays legitimate: gh-release `body:`/
# `draft:`/`prerelease:` and cache
# `key:`/`restore-keys:` and `cache-dependency-path:` are not
# destinations (the latter is not an exact destination key) and keep
# their existing sanctioned interpolations.
# The scanner spellings are the same file/image/network selection
# holes one action over again, and several are hyphen/underscore
# neighbours of gated keys. aquasecurity/trivy-action's `image-ref:`
# names the image the scanner pulls and scans (the hyphen twin of
# the already-gated `image:` on anchore/scan-action) and its
# `scan-ref:` names the scan target the scanner resolves (the exact
# analogue of the already-gated `image:`/`path:` selection), while
# its `cache-dir:` names the directory the scanner's vulnerability
# database and image layers are cached in (the hyphen twin of the
# already-gated `cache-directory:`) and its `docker-host:` names the
# Docker daemon endpoint the scanner connects to for container
# inspection (a network destination one input name over from the
# already-gated setup-buildx `endpoint:`). anchore/scan-action's
# `sbom:` names the SBOM file the scanner reads (a file-read
# destination one input name over from the already-gated `path:`),
# its `vex:` names the VEX documents file the scanner reads to
# suppress vulnerabilities (the exact analogue of `config-file:`)
# and its `config:` names the Grype configuration files the scanner
# reads for scan behaviour (the bare neighbour of the already-gated
# `config-file:`). All seven passed this audit with zero errors
# while the runner scanned a caller-chosen image/target, cached to
# a caller-selected directory, connected to a caller-chosen Docker
# daemon, and read caller-selected SBOM/VEX/config files on the
# shared self-hosted pool. All seven now hold to the same sanctioned
# set; keys stay matched case-insensitively and the shared function
# already covers job-level reusable-call with: and composite steps.
# The scanner spellings were still not exhausted either, and several
# are singular neighbours of already-gated keys on the same actions.
# aquasecurity/trivy-action's `output:` writes the scan results to a
# file with the specified name (the singular neighbour of the
# already-gated `outputs:` on docker/build-push-action and
# `output-file:` on anchore/scan-action), its `template:` names the
# template file used to render the output (a file-read destination
# one input name over from the already-gated `config:` on the
# sibling anchore actions, and code-bearing, as Trivy executes the
# template while rendering), its `trivy-config:` names the trivy.yaml
# configuration file the scanner reads (the prefixed neighbour of
# the already-gated `config:`), its `input:` names the tar file or
# image reference the scanner scans (the exact analogue of the
# already-gated `scan-ref:` on the same action), its `tf-vars:`
# names the Terraform tfvars file the scanner reads for IaC scanning
# (the exact analogue of `config-file:`), its `trivyignores:` names
# the .trivyignore files the scanner reads to suppress findings
# (the exact analogue of the already-gated `vex:` on
# anchore/scan-action, one action over), its `ignore-policy:` names
# the OPA Rego policy file the scanner reads to filter
# vulnerabilities (a policy file the scanner executes against
# findings, the exact analogue of `template:` one input name over),
# and its `skip-dirs:`/`skip-files:` name the directories/files the
# scanner traversal skips (file-selection one input name over from
# the already-gated `files:`). anchore/sbom-action's
# `artifact-name:` names the SBOM file the action generates and
# uploads (the exact analogue of the already-gated `name:` on
# actions/download-artifact, one action over). All ten passed this
# audit with zero errors while the runner wrote scan results to a
# caller-selected file, rendered them through a caller-selected
# template, read caller-selected config/tfvars/ignore/policy files,
# scanned a caller-selected tarball, skipped caller-selected paths
# and uploaded a caller-named SBOM on the shared self-hosted pool.
# All ten now hold to the same sanctioned set; keys stay matched
# case-insensitively and the shared function already covers
# job-level reusable-call with: and composite steps.
# The scanner threshold spellings are the same selection hole one
# shape over: every destination above selects WHAT the action
# reads/writes where, but the scanner actions also select WHETHER
# (and how loudly) a finding fails the job. aquasecurity/trivy-
# action's `severity:` names the severities the scanner reports
# (caller selecting `severity: UNKNOWN` alone reports nothing a
# gate can fail on) and its `exit-code:` names the exit code the
# runner sees when vulnerabilities are found (caller selecting
# `exit-code: 0` reports every finding as success); anchore/scan-
# action's `severity-cutoff:` names the minimum severity that
# fails the build and its `fail-build:` is the binary that decides
# whether a failing finding turns the step red at all (caller
# selecting `fail-build: false` silences every finding). All four
# passed this audit with zero errors while the caller muted the
# security gate unscreened -- the exact false-green loss already
# banned for strategy fail-fast interpolation, job-level if: and
# continue-on-error, one action over -- because the destination
# list held only what-is-selected inputs, never how-strict inputs.
# All four now hold to the same sanctioned set (static thresholds
# stay legitimate; a template author choosing `severity:
# CRITICAL,HIGH` is a deliberate gate, while a caller expression
# choosing it is unscreened loosening); keys stay matched case-
# insensitively and the shared function already covers job-level
# reusable-call with: and composite steps.
# The scanner check-selection spellings are the same selection
# hole one shape over again, on the same two scanner actions:
# the thresholds above decide how strictly a finding is judged,
# but these inputs decide which findings are ever looked for.
# aquasecurity/trivy-action's `scan-type:` names the scan system
# (caller selecting `scan-type: config` scans config only, never
# the image vulnerabilities the gate exists to catch), its
# `scanners:` names the check families that run (caller
# selecting `scanners: vuln` alone never runs the secret/misconfig
# scanners -- its pre-rename spelling `security-checks:` is the
# same input on older pins), its `vuln-type:` names the package
# types scanned (`os` alone never scans library vulnerabilities),
# its `ignore-unfixed:` drops every unfixed vulnerability from
# the report, its `format:` names the report format (caller
# selecting `format: table` produces no SARIF for the upload
# gate to consume), its `limit-severities-for-sarif:` is the
# severity twin of the already-gated `severity:` one input name
# over, and its `skip-setup-trivy:` skips the pinned Trivy
# installation in favour of whatever binary the runner already
# carries. github/codeql-action/init's `languages:` names the
# languages analysed (caller selecting one language never
# analyses the rest), its `queries:`/`quality-queries:` name the
# query suites that run (caller selecting a narrow suite runs
# fewer security queries), its `packs:` names the CodeQL packs
# downloaded and executed, its `registries:` names the
# registries those packs are downloaded from (a network
# destination one input name over from the already-gated
# registry-url:), its `tools:` names the CodeQL bundle -- a
# version channel or a tarball URL the init step downloads and
# executes, its `build-mode:` names how the analysis database
# is built (`none` never builds the source), its
# `analysis-kinds:` names the analysis kind (`code-quality`
# never runs the code-scanning kind) and its `source-root:`
# names the source tree analysed (a filesystem destination one
# input name over from the already-gated path:). All seventeen
# passed this audit with zero errors while the caller muted
# whole scanner check families unscreened -- the exact
# false-green loss already banned for thresholds, fail-fast
# interpolation, job-level if: and continue-on-error, one
# action over -- because the destination list held only
# what-is-read/written and how-strict inputs, never
# which-checks-run inputs. All seventeen now hold to the same
# sanctioned set (static selections stay legitimate; a template
# author choosing `scanners: vuln,secret` is a deliberate gate,
# while a caller expression choosing it is unscreened
# loosening); keys stay matched case-insensitively and the
# shared function already covers job-level reusable-call with:
# and composite steps. The bare `version:`/`cache:` spellings
# stay out on purpose: they collide with legitimate wiring in
# the shared reusables themselves (pnpm/action-setup's version
# from a validating run-step's outputs, setup-node's cache
# mode), the same collision class already exempted for cache
# key/restore-keys/cache-dependency-path above.
# The Lean verification spellings are the same which-checks-run
# hole one action over again, on the only proof-checking action
# the estate pins: leanprover/lean-action's `build:`/`test:`/
# `lint:`/`mk_all-check:` booleans decide whether `lake build`,
# `lake test`, `lake lint` and `lake exe mk_all --check` run at
# all, its `leanchecker:`/`nanoda:` booleans decide whether the
# environment checkers that re-check the elaborated terms run at
# all, its `axiom-audit:` boolean decides whether the axiom audit
# runs at all, and its `auto-config:` is the master switch that
# configures the action from the Lake workspace in the first
# place -- so `build: ${{ inputs.build }}` with a caller false
# reports a passing verification job that never built, never
# tested, never linted, never ran a single checker or axiom
# audit: the exact false-green loss already banned for scanner
# check selection, fail-fast interpolation, job-level if: and
# continue-on-error, one action over. Its `nanoda-allow-sorry:`
# goes one step further and permits the sorryAx axiom outright
# (proofs admitted unsound while the audit stays green), its
# `axiom-audit-allow:` names the allowlisted axioms the audit
# accepts and its `axiom-audit-root:` names the root namespace
# audited (caller selecting either decides which unsoundness
# the audit forgives and which tree it stops at), and its
# `lake-package-directory:` names the directory the action
# reads as the Lake package (a filesystem destination one input
# name over from the already-gated path:/context:). Its
# `mk_all-args:`/`test-args:`/`lint-args:`/`leanchecker-args:`
# are command-line fragments the action splices into the
# `lake exe mk_all --check`, `lake test`, `lake lint` and
# `lake env leanchecker` invocations -- the code-bearing *-args
# twins of the already-gated docker build-push `build-args:`,
# which already holds this same spelling on this action. All
# sixteen passed this audit with zero errors while a caller
# expression muted whole Lean verification families, permitted
# sorry, allowlisted axioms, narrowed the audit root, spliced
# unchecked arguments into checker invocations and pointed the
# action at a caller-selected package directory on the shared
# self-hosted pool. All sixteen now hold to the same sanctioned
# set (static selections stay legitimate; a template author
# choosing `build: "false"` is a deliberate gate, while a caller
# expression choosing it is unscreened loosening); keys stay
# matched case-insensitively and the shared function already
# covers job-level reusable-call with: and composite steps. The
# remaining lean-action spellings stay out on purpose:
# `use-github-cache:`/`use-mathlib-cache:` only enable caching
# (they cannot mute a check), `check-reservoir-eligibility:` and
# `reinstall-transient-toolchain:` are eligibility/bookkeeping
# shape, and the bare `version:`/`cache:` spellings stay out
# for the collision reason already documented above. The
# deprecated alias `lean4checker:` no longer stays out: it is
# the gated `leanchecker:` under its old name, so it now holds
# to the sanctioned set like every other check selector (see
# the destination-list note below).
# The SARIF upload file is the same destination one input name
# over the already-gated `file:`/`output-file:`/`output:` on the
# scanner and upload actions: `github/codeql-action/upload-sarif`'s
# `sarif_file:` (documented as the SARIF file to upload, three more
# letters off `file:`) selects which workspace file the action
# reads and publishes to GitHub Advanced Security, so a template
# spelling `sarif_file: ${{ inputs.sarif-file }}` passed this audit
# with zero errors while the runner uploaded a caller-selected file
# (any credential material an earlier step wrote into the
# workspace, e.g. a cloud credentials file, publishes to GHAS in
# the clear) before any validating run: script could screen it.
# It now holds to the same sanctioned set (static selections and
# the sanctioned workspace/runner-temp compositions stay
# legitimate); keys stay matched case-insensitively and the hyphen
# twin `sarif-file:` -- which resolves to the same INPUT_SARIF_FILE
# the runner hands the action, exactly like the already-gated
# package_json_file/package-json-file twins -- is held too; the
# shared function already covers job-level reusable-call with: and
# composite steps.
# The CodeQL result-delivery spellings are the same false-green
# hole one action over from the already-gated init check
# selection, on the two codeql-action steps the init step feeds:
# `github/codeql-action/analyze`'s `upload:` (documented
# always/failure-only/never -- the runner uploads the SARIF to
# Code Scanning only for the first two, so
# `upload: ${{ inputs.upload }}` with a caller `never` runs the
# analysis and never publishes a single finding, green), its
# `category:` (the automationDetails id Code Scanning files the
# analysis under, so a caller-selected category files every
# result where no dashboard watches), and
# `github/codeql-action/upload-sarif`'s own `category:` (the same
# filing selector on the standalone uploader) plus its
# `checkout_path:` (the directory the action reads the SARIF file
# from, defaulting to github.workspace -- a filesystem destination
# one input name over from the already-gated sarif_file:, so
# `checkout_path: ${{ inputs.path }}` with a static sarif_file
# reads a caller-selected runner file and publishes it to GHAS).
# All three passed this audit with zero errors while the runner
# suppressed or misfiled the CodeQL findings unscreened -- the
# exact false-green loss already banned for init check selection,
# scanner thresholds and lean-action verification selection, one
# action over -- because the destination list held what-is-read
# inputs, never whether-and-where results are delivered. All
# three now hold to the same sanctioned set (static selections
# stay legitimate; a template author choosing `upload: always`
# is a deliberate gate, while a caller expression choosing it
# is unscreened loosening); keys stay matched case-insensitively
# and the shared function already covers job-level reusable-call
# with: and composite steps.
# The file/execution-selection spellings are the same file-read
# and executed-command holes with different input names. peter-
# evans/create-or-update-comment's `body-file:` names the file
# whose contents become the published comment (the `-file`
# neighbour of the already-gated body_path:/body-path: pair —
# `body-file: ${{ inputs.notes-file }}` reads a caller-selected
# runner file, e.g. workspace credential material an earlier step
# wrote, and publishes it as the comment), and snyk/actions
# spell the same selection as docker-image:/target-file:/
# command:/args: (a docker-image the scanner pulls and scans,
# the prefixed neighbour of the already-gated image:/image-ref:;
# a target-file manifest the scanner reads, one input name over
# from the already-gated file:/input:; a command subcommand that
# decides which scanner entry point executes and which findings
# ever run; and args: CLI fragments the action splices into that
# command, the generic twin of the already-gated build-args:/
# leanchecker-args: spellings — the with:-level twin of the
# already-banned Docker step args:/entrypoint: override).
# All five passed this audit with zero errors while the runner
# read caller-selected files, scanned a caller-chosen image,
# executed a caller-selected scanner subcommand with caller-
# spliced arguments and published caller-selected file contents
# on the shared self-hosted pool. All five now hold to the same
# sanctioned set (static selections and the sanctioned
# workspace/runner-temp compositions stay legitimate); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (body_file, docker_image, target_file) are derived mechanically,
# and the shared function already covers job-level reusable-call
# with: and composite steps.
# The build-execution spellings are the same execution-selection
# hole one action over from the already-gated build-push tags:/
# builder:/target:/network: family, on the same action:
# docker/build-push-action's `push:` decides whether the builder
# pushes the built image to the tagged registries with the job's
# docker credentials (caller selecting `push: ${{ inputs.push }}`
# turns a build-only verification job into a publish job), its
# `load:` decides whether the image is loaded into the runner's
# docker image store, its `pull:` decides whether base images are
# pulled from their registries before the build, and its
# `provenance:`/`attests:` decide which supply-chain attestations
# the builder generates for the image. All five passed this audit
# with zero errors while the runner published, loaded, pulled and
# attested unscreened on the shared self-hosted pool. All five now
# hold to the same sanctioned set (static selections stay
# legitimate; a template author choosing `push: "false"` is a
# deliberate build-only gate, while a caller expression choosing
# it is unscreened publishing); keys stay matched case-
# insensitively and the shared function already covers job-level
# reusable-call with: and composite steps.
# The scanner-delivery spellings are the same false-green hole
# one shape over from the already-gated trivy/anchore check
# selection, on the same two scanner actions and the artifact
# uploader: aquasecurity/trivy-action's `skip-db-update:`/
# `skip-java-db-update:`/`skip-policy-update:` skip the
# vulnerability, Java and policy database updates the scan runs
# against (caller selecting `skip-db-update: ${{ inputs.skip }}`
# scans against a stale or empty database and reports nothing a
# gate can fail on); anchore/scan-action's `output-format:` names
# the report format (caller selecting `table` produces no SARIF
# for the upload gate to consume -- the exact analogue of the
# already-gated trivy `format:`), its `only-fixed:` drops every
# unfixed vulnerability from the report (the exact analogue of
# the already-gated trivy `ignore-unfixed:`), and its
# `image-digest:` names the exact image digest the scanner pulls
# and scans (the digest twin of the already-gated `image:` on
# the same action); and actions/upload-artifact's
# `if-no-files-found:` names the failure behaviour when no files
# match (caller selecting `ignore` reports a missing build
# artifact as success). All seven passed this audit with zero
# errors while the caller muted whole scanner data families, the
# report format, the unfixed findings and the artifact delivery
# unscreened -- the exact false-green loss already banned for
# scanner check selection, thresholds and the lean-action
# verification selection, one action over -- because the
# destination list held only what-is-read/written and
# which-checks-run inputs, never whether-and-how results are
# delivered where the gate reads them. All seven now hold to the
# same sanctioned set (static selections stay legitimate; a
# template author choosing `output-format: table` is a deliberate
# report gate, while a caller expression choosing it is
# unscreened loosening); keys stay matched case-insensitively,
# the hyphen/underscore twins (skip_db_update, image_digest,
# output_format, only_fixed, if_no_files_found) are derived
# mechanically, and the shared function already covers job-level
# reusable-call with: and composite steps.
# The builder-daemon spellings are the same execution-configuration
# hole one action over from the already-gated build-push builder:/
# target:/network: family and setup-buildx driver:/endpoint: pair,
# on the setup-buildx action itself: docker/setup-buildx-action's
# `driver-opts:` (documented as e.g. `image=moby/buildkit:master`
# -- driver-specific options spliced into `buildx create`, so a
# caller-selected `image=` names a BuildKit image the runner
# pulls and executes and a caller-selected `network=`/`env.*`
# re-homes the daemon), its `buildkitd-flags:` (BuildKit daemon
# flags the action passes to the buildkitd process it starts --
# caller-selected `--oci-worker-net=host` hands the build the
# runner's network, `--rootless=false` drops the daemon's
# privilege boundary), and its `buildkitd-config:`/
# `buildkitd-config-inline:` (the daemon config file, or the
# inline TOML itself, the action writes and starts buildkitd
# with -- caller-selected `[registry.*.mirrors]` redirects every
# base-image pull through a caller mirror whose layers the
# builder then executes). All four passed this audit with zero
# errors while the shared self-hosted runner created and started
# a caller-configured builder daemon unscreened. All four now
# hold to the same sanctioned set (static selections stay
# legitimate; a template author pinning
# `driver-opts: image=moby/buildkit:v0.16.0` is a deliberate
# builder gate, while a caller expression choosing it is
# unscreened daemon configuration); keys stay matched case-
# insensitively, the hyphen/underscore twins (driver_opts,
# buildkitd_flags, buildkitd_config, buildkitd_config_inline)
# are derived mechanically, and the shared function already
# covers job-level reusable-call with: and composite steps.
# The mirror spellings are the same toolchain-download hole one
# input name over from the already-gated setup-node `registry-url:`,
# setup-go `go-download-base-url:` and setup-dotnet `source-url:`
# network destinations, on setup-node/setup-python themselves:
# actions/setup-node's `mirror:` names "an alternative mirror to
# download Node.js binaries from" and actions/setup-python's
# `mirror:` names the "Base URL for downloading Python
# distributions" -- in both cases the action downloads the
# toolchain binary from that host and the runner then executes the
# downloaded code, so `mirror: ${{ inputs.mirror }}` ran a
# caller-chosen mirror's toolchain binary unscreened on the shared
# self-hosted pool while this audit saw only benign setup wiring.
# It now holds to the same sanctioned set (a template author
# pinning `mirror: https://nodejs.org/dist` is a deliberate
# toolchain gate, while a caller expression choosing it is
# unscreened toolchain sourcing); the key stays matched
# case-insensitively and the shared function already covers
# job-level reusable-call with: and composite steps.
# The signing-toolchain and SARIF-directory spellings are the same
# toolchain-download / filesystem-destination holes one input name
# over on two other pinned actions: sigstore/cosign-installer's
# `cosign-release:` ("cosign release version to be installed",
# including `main` for installing from the main branch) selects
# the cosign binary the installer downloads and the runner then
# executes -- the same download-and-execute class as the already-
# gated `go-download-base-url:`/`mirror:` and the CodeQL `tools:`
# bundle selection, one input name over from the already-gated
# `install-dir:` on the same action (where that binary is
# installed); and github/codeql-action/analyze's `output-dir:` is
# "the path of the directory in which to save the SARIF results"
# -- a filesystem destination one input name over from the
# already-gated `sarif-file:`/`category:` result-delivery inputs
# on the same action. Both passed this audit with zero errors
# while the runner executed an unscreened signing-toolchain
# binary, or wrote analysis results to a caller-selected
# directory outside the job workspace on the shared self-hosted
# pool. Both now hold to the same sanctioned set (static
# selections stay legitimate; a template author pinning
# `cosign-release: v3.1.5` or `output-dir: ../results` is a
# deliberate gate, while a caller expression choosing it is
# unscreened toolchain sourcing / result redirection); keys stay
# matched case-insensitively, the underscore twins
# (cosign_release, output_dir) derive mechanically, and the
# shared function already covers job-level reusable-call with:
# and composite steps.
# The execution/credential-delivery toggle spellings are the same
# unscreened-selection hole one input name over from already-
# gated neighbours, on eight more pinned actions, and several are
# boolean toggles of the exact shape already held for build-push
# (push:/load:/pull:) and lean-action (build:/test:/lint:).
# pnpm/action-setup's `run_install:` runs `pnpm install` -- which
# executes the workspace lifecycle scripts -- in a step whose
# only job is toolchain setup, one input name over from the
# already-gated `dest:`/`package_json_file:` on the same action,
# so `run_install: ${{ inputs.install }}` turned a setup step
# into dependency installation unscreened. astral-sh/setup-uv's
# `enable-cache:` turns on the actions/cache restore/save of the
# already-gated `cache-local-path:` directory (on a shared
# self-hosted pool a restored cache is extracted before any
# validating run: script can screen it, and a saved cache
# outlives the job), one input name over from that gate.
# softprops/action-gh-release's `fail_on_unmatched_files:` is
# the failure-behaviour twin of the already-gated
# upload-artifact `if-no-files-found:` one action over (caller
# selecting false reports a missing release asset as success).
# actions/upload-artifact's `include-hidden-files:` widens the
# already-gated `path:`/`pattern:` file selection to hidden
# files, so a caller-selected true publishes credential material
# an earlier step wrote into the workspace as a downloadable
# artifact. google-github-actions/auth's
# `create_credentials_file:`/`cleanup_credentials:` are the
# credential-file lifecycle toggles of that action -- whether
# the minted service-account credentials are written to a file
# on the runner at all, and whether that file is removed
# afterwards -- the exact analogue of the already-gated checkout
# `persist-credentials:` boolean, one action over from the
# already-gated `credentials:`/`credentials_json:` on the same
# action. aws-actions/configure-aws-credentials'
# `output-credentials:` decides whether the minted session
# credentials are exported to the job environment the later
# steps (and any re-published outputs) read, one input name over
# from the already-gated `role-to-assume:` on the same action.
# docker/build-push-action's `no-cache:` forces every build RUN
# layer -- whose instructions the already-gated `dockerfile:`/
# `file:` selected -- to re-execute instead of reusing the
# cached layers, one input name over from the already-gated
# `push:`/`load:`/`pull:` execution toggles on the same action.
# All eight passed this audit with zero errors while the runner
# installed dependencies, restored a cache, masked a missing
# asset as success, published hidden files, wrote or left a
# credentials file, exported or withheld minted credentials, or
# rebuilt every layer unscreened on the shared self-hosted pool.
# All eight now hold to the same sanctioned set (static
# selections stay legitimate; a template author pinning
# `run_install: false` or `fail_on_unmatched_files: true` is a
# deliberate gate, while a caller expression choosing it is
# unscreened execution / credential delivery); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (run-install, enable_cache, fail-on-unmatched-files,
# include_hidden_files, create-credentials-file,
# cleanup-credentials, output_credentials, no_cache) derive
# mechanically, and the shared function already covers job-
# level reusable-call with: and composite steps.
# The Snyk scanner-threshold spellings are the same false-green
# hole one action over from the already-gated trivy `severity:`/
# `exit-code:` and anchore `severity-cutoff:`/`fail-build:` pairs:
# snyk/actions' `severity-threshold:` names the minimum severity
# the scan reports (caller selecting `low` alone inverts the
# gate's intent -- every finding below the loosened threshold is
# dropped from the report the job is judged on) and its
# `fail-on-issues:` is the binary that decides whether any
# finding fails the step at all (caller selecting `false` reports
# every vulnerability as success). Both passed this audit with
# zero errors while the caller muted the Snyk gate unscreened --
# the exact false-green loss already banned for scanner
# thresholds, fail-fast interpolation, job-level if: and
# continue-on-error, one action over -- because the threshold
# coverage stopped at the two scanner actions already gated and
# matching is exact, so the longer `severity-threshold:` name
# never matched the gated `severity:` short name. Both now hold
# to the same sanctioned set (static selections stay legitimate;
# a template author pinning `severity-threshold: high` and
# `fail-on-issues: true` is a deliberate gate, while a caller
# expression choosing them is unscreened loosening); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (severity_threshold, fail_on_issues) derive mechanically, and
# the shared function already covers job-level reusable-call
# with: and composite steps.
# The Scorecard results-file spelling is the same file-write
# destination one action over from the already-gated anchore
# `output-file:` and trivy `output:` pair: ossf/scorecard-
# action's `results_file:` names the SARIF report file the
# scanner writes its findings to, and a caller-selected value
# (`results_file: ${{ inputs.results-file }}`) directs that
# write outside the job workspace on the shared self-hosted
# pool -- e.g. over a sibling job's report or runner-temp
# file -- before any validating run: script can screen it.
# It passed this audit with zero errors because the file-
# output coverage stopped at the two scanner actions already
# gated and matching is exact, so the `results_file:` name
# never matched `output-file:`. It now holds to the same
# sanctioned set (static selections stay legitimate; a
# template author pinning `results_file: results.sarif` is a
# deliberate report path, while a caller expression choosing
# it is unscreened destination selection); keys stay matched
# case-insensitively, the hyphen twin (`results-file`)
# derives mechanically, and the shared function already
# covers job-level reusable-call with: and composite steps.
# The setup-java spellings are the same file/network selection
# holes one action over (and, for one of them, one spelling
# over) from already-gated neighbours, on the toolchain setup
# action whose other inputs are already heavily gated. First,
# the JDK-archive input: actions/setup-java documents
# `jdk-file:` ("Path to where the compressed JDK is
# located") as its real spelling, with `jdkFile:` as the
# deprecated alias -- and the gate above holds `jdkfile:`,
# which is the camel alias downcased, never the real hyphenated
# name, so `jdk-file: ${{ inputs.jdk }}` read and unpacked a
# caller-selected JDK archive on the shared self-hosted pool
# while this audit saw only benign setup wiring (a
# hyphenated name is not a separator twin of a spaceless one --
# the separator-twin derivation maps hyphen<->underscore,
# it cannot insert a hyphen into `jdkfile`). Second, the
# version-manifest sibling: `java-version-file:` names the
# .java-version/.tool-versions/.sdkmanrc file the action reads
# to resolve the JDK version it downloads (with `distribution:`
# absent, the manifest even supplies the distribution), the
# exact analogue of the already-gated node-version-file:/
# python-version-file:/go-version-file: trio, which the list
# never matched because the name carries the java- prefix.
# Third, the Maven network destinations: `mvn-repositories:` /
# `mvn-plugin-repositories:` select the dependency and plugin
# repository URLs (format `repository-id:repository-url:
# snapshots-enabled`) the action writes into the generated
# settings.xml and the build then downloads dependencies and
# EXECUTES plugins from -- network destinations one input name
# over from the already-gated setup-dotnet `source-url:` and
# setup-node `registry-url:` (plugin repositories are
# code-bearing), while `mvn-mirrors:` selects the
# `mirror-id:mirror-url:mirror-of` mirror URLs every other
# repository's artefacts are proxied through -- the exact
# analogue of the already-gated setup-node/setup-python
# `mirror:`. All five passed this audit with zero errors while
# the runner read a caller-selected JDK archive and version
# manifest, and downloaded build dependencies and plugins
# through caller-chosen repositories and mirrors on the shared
# self-hosted pool. All five now hold to the same sanctioned
# set (static selections stay legitimate; a template author
# pinning `mvn-mirrors: mirror:https://repo.maven.apache.org/
# maven2:central` is a deliberate toolchain gate, while a
# caller expression choosing it is unscreened toolchain
# sourcing); keys stay matched case-insensitively, the
# hyphen/underscore twins (jdk_file, java_version_file,
# mvn_repositories, mvn_plugin_repositories, mvn_mirrors)
# derive mechanically, and the shared function already covers
# job-level reusable-call with: and composite steps. The
# phantom `jdkfile:` spelling stays in the list as defence in
# depth (it covers the `jdkFile:` camel alias downcased, and any
# sibling spelled without the hyphen); non-destination
# setup-java wiring (java-version, distribution, cache,
# check-latest, server-username and the other shape inputs the
# credential note below already exempts) keeps its legitimate
# expressions.
# The build-push/AWS/setup-dotnet spellings are the same
# file-write, credential-delivery and cache-destination holes
# one input name over from already-gated neighbours. First,
# docker/build-push-action's `iidfile:` ("Path to the file to
# write image ID to") and `metadata-file:` ("Path to the file
# to write build metadata to") are file-write destinations one
# input name over from the already-gated `output-file:` and
# `results_file:` pair -- a caller-selected value directs the
# builder's write over a sibling job's file on the shared
# self-hosted pool. Second, aws-actions/configure-aws-
# credentials' `output-env-credentials:` decides whether the
# minted session credentials are exported to the environment
# of every step that follows, the credential-delivery toggle
# one input name over from the already-gated
# `output-credentials:` on the same action. Third,
# actions/setup-dotnet's `cache-package-directories:` selects
# the directories whose NuGet packages the action
# restores/saves, the cache-destination analogue one input
# name over from the already-gated `cache-directory:` on the
# same action (a restored cache is extracted before any
# validating run: script can screen it). All four passed this
# audit with zero errors while the runner wrote builder
# output, exported minted credentials, or restored a cache
# through caller-chosen names on the shared pool. All four
# now hold to the same sanctioned set (static selections stay
# legitimate; a template author pinning `iidfile:
# ./image-id.txt` or `output-env-credentials: true` is a
# deliberate gate, while a caller expression choosing it is
# unscreened destination / credential-delivery selection);
# keys stay matched case-insensitively, the hyphen/underscore
# twins (metadata_file, output_env_credentials,
# cache_package_directories) derive mechanically (`iidfile:`
# is spaceless, so it has no separator twin), and the shared
# function already covers job-level reusable-call with: and
# composite steps.
# The build-push/AWS/setup-node spellings are the same network,
# privilege, file-read and credential-delivery holes one input
# name over from already-gated neighbours. First,
# docker/build-push-action's `add-hosts:` ("List of a customs
# host-to-IP mapping", extra /etc/hosts entries the build
# containers resolve) is a network destination one input name
# over from the already-gated `network:`/`driver:` pair -- a
# caller-selected mapping redirects build-time host resolution
# unscreened. Its `allow:` ("List of extra privileged
# entitlement", e.g. `network.host,security.insecure`) selects
# the privileged BuildKit entitlements the build runs with --
# caller-selected privilege scope one input name over from the
# already-gated `driver:` on the same action. Second,
# configure-aws-credentials' `sts-endpoint:` ("Custom STS
# endpoint URL... instead of the default AWS STS endpoint for
# the region") is a network destination one input name over
# from the already-gated `http-proxy:` -- every assume-role
# call, and the minted credentials it returns, transit the
# caller-chosen endpoint. Its `web-identity-token-file:` ("Use
# the web identity token file from the provided file system
# path in order to assume an IAM role using a web identity")
# is a file-read destination one input name over from the
# already-gated `secret-files:` -- the action reads the OIDC
# token from a caller-selected path. Third, actions/setup-node's
# `always-auth:` ("Set always-auth in npmrc") decides whether
# the action writes registry auth to the .npmrc config -- the
# credential-delivery toggle one input name over from the
# already-gated `output-env-credentials:` on
# configure-aws-credentials. All five passed this audit with
# zero errors while the runner resolved build hosts, granted
# privileged build entitlements, routed STS calls, read an OIDC
# token, or wrote registry auth through caller-chosen names on
# the shared self-hosted pool. All five now hold to the same
# sanctioned set (static selections stay legitimate; a template
# author pinning e.g. `allow: network.host` is a deliberate
# gate, while a caller expression choosing it is unscreened
# network/privilege selection); keys stay matched
# case-insensitively, the hyphen/underscore twins (add_hosts,
# sts_endpoint, web_identity_token_file, always_auth) derive
# mechanically (`allow:` is spaceless, so it has no separator
# twin), and the shared function already covers job-level
# reusable-call with: and composite steps.
# The docker/bake-action spellings are the same network, build-
# context and build-selection holes one input name over from
# already-gated neighbours on the same builder action family
# (`files:`, `builder:`, `load:`/`push:`/`provenance:`/`sbom:`
# above). bake-action's `source:` ("Context to build from. Can
# be either local to specify the working directory or a remote
# bake definition") is a code-source/network destination one
# input name over from the already-gated `context:`/`files:` --
# a remote bake definition is unpinned code/data fetched by the
# builder before any validating run script can screen it. Its
# `set:` ("List of targets values to override (eg.
# targetpattern.key=value)") goes further: it overrides arbitrary
# bake attributes (targets outputs, tags, cache-from), so a
# caller-selected `set:` rewrites destinations the action's own
# gated `outputs:`/`tags:`/`cache-from:` inputs were meant to fix
# -- the same bypass class through one generic override channel.
# Its `vars:` (key=value variables injected into the Bake
# definition) is the bake analogue of build-push-action's
# already-gated `build-args:`, selecting build-time inputs the
# Dockerfile consumes. Its `targets:` ("List of bake targets")
# selects which build targets execute (which RUN steps run), the
# plural twin of the already-gated `target:` on this audit. All
# four passed this audit with zero errors while the builder
# fetched a caller-chosen context, overrode caller-chosen build
# attributes/variables, or executed caller-chosen build targets
# on the shared self-hosted pool. All four now hold to the same
# sanctioned set (static selections stay legitimate; a template
# author pinning `source: .`/a static override is a deliberate
# gate, while a caller expression choosing it is unscreened
# destination selection); keys stay matched case-insensitively
# and all four are spaceless, so no separator twin derives
# mechanically, and the shared function already covers job-level
# reusable-call with: and composite steps.
# The docker/metadata-action spellings are the same build-
# selection and published-image-content holes one input name
# over from already-gated neighbours on the same builder
# action family (`images:`, `flavor:`, `bake-file:` above;
# `targets:`/`target:` from FEAT76). metadata-action's
# `bake-target:` ("Bake target to use") selects which bake
# build targets the builder executes (which RUN steps run),
# the singular-with-prefix twin of bake-action's already-
# gated `targets:` and build-push's already-gated `target:`
# -- `bake-target: ${{ inputs.target }}` executed a
# caller-selected build target on the shared self-hosted
# pool with zero errors. Its `labels:`/`annotations:` pair
# (the exact input names metadata-action documents -- "List
# of labels/annotations to apply to image" -- and the same
# pair build-push-action documents) selects the published
# image metadata the builder writes onto the pushed image
# itself, including org.opencontainers.image.* provenance
# labels: a caller expression choosing them rewrites what
# the published artifact claims about its own source. All
# three now hold to the same sanctioned set (static
# selections stay legitimate; a template author pinning
# `bake-target: app` is a deliberate gate, while a caller
# expression choosing it is unscreened selection); keys stay
# matched case-insensitively, the hyphen twin (`bake_target`)
# derives mechanically, and the shared function already
# covers job-level reusable-call with: and composite steps.
# The build-evaluation spellings are the same execution-
# selection hole one input name over from the already-gated
# push:/load:/pull: toggles on docker/build-push-action and
# docker/bake-action -- the two builder actions whose
# action.yml documents this pair. Both document `call:` as
# "Set method for evaluating build (e.g., check)": the
# default method builds the images, while a caller-selected
# `check` evaluates the bake definition without executing
# the build at all, so `call: ${{ inputs.call }}` turns a
# build-verification job into an evaluate-only job that
# reports green without building anything -- the exact
# false-green loss already banned for lean-action
# `build: false`, the scanner check selection and
# build-push `push: false`, one input name over. The
# cache-selection twin is docker/build-push-action's
# `no-cache-filters:` ("Do not cache specified stages"): it
# selects which stages bypass the build cache, forcing
# those stages' RUN layers -- whose instructions the
# already-gated dockerfile:/file: selected -- to
# re-execute, the stage-scoped twin of the already-gated
# `no-cache:` one input name over on the same action.
# Both passed this audit with zero errors while the runner
# evaluated a caller-selected method or re-executed
# caller-selected stages on the shared self-hosted pool.
# Both now hold to the same sanctioned set (static
# selections stay legitimate; a template author pinning
# `call: build` or `no-cache-filters: base` is a
# deliberate gate, while a caller expression choosing them
# is unscreened execution selection); keys stay matched
# case-insensitively, `call:` is spaceless so it has no
# separator twin and the hyphen twin (`no_cache_filters`)
# derives mechanically, and the shared function already
# covers job-level reusable-call with: and composite
# steps. The remaining build-push resource-shaping inputs
# (`cgroup-parent:`, `shm-size:`, `ulimit:`) stay out on
# purpose: they shape container resource accounting at
# build time but select neither code, files, network nor
# whether the build executes, so they are not the
# execution-selection hole this gate closes.
# actions/checkout's `allow-unsafe-pr-checkout:` is the pwn-request
# toggle one input name over from the already-gated
# `persist-credentials:` on the same action: its action.yml
# documents it as "Required to check out fork pull request code
# from a workflow triggered by pull_request_target or
# workflow_run... fetching and executing a fork's code in that
# trusted context commonly leads to pwn request
# vulnerabilities." It therefore joins this list so an
# expression-selected value (`${{ inputs.allow-unsafe }}`,
# `${{ matrix.x }}`) is held to the sanctioned set at step,
# job-level reusable-call and composite level exactly like the
# execution toggles above -- and the checkout-specific block
# below additionally requires boolean false on checkout steps
# themselves, so even a static `allow-unsafe-pr-checkout: true`
# cannot opt the shared self-hosted pool into executing fork
# code under the base repo's token and secrets; keys stay
# matched case-insensitively and the underscore twin
# (`allow_unsafe_pr_checkout`) derives mechanically.
# The sparse-checkout, tag-affix and Scorecard-delivery spellings are
# the same file/image/result selection holes one input name over
# from already-gated neighbours on three more pinned actions.
# actions/checkout's `sparse-checkout:` names the paths the action
# materialises -- a caller-selected list can exclude the
# verification sources the later run: steps are meant to check (so
# the job passes vacuously) or restrict the tree to a caller slice,
# the file-selection analogue of the already-gated `files:`/
# `skip-files:`/`skip-dirs:` pair -- and its
# `sparse-checkout-cone-mode:` decides whether that selection is
# cone-mode or full-path matching, so it selects which of the
# caller's paths actually materialise. docker/metadata-action's
# `prefix:`/`suffix:` are the per-tag affix spellings of the
# already-gated `flavor:` on the same action (`flavor:` sets the
# prefix/suffix applied to every generated tag; `prefix:`/
# `suffix:` set them per tag type), so a caller-selected affix
# retags -- and, with the job's docker credentials, republishes --
# the image under caller-chosen references one input name over from
# the already-gated `tags:`/`images:`, and its `latest:` (documented
# auto/always/never) decides whether a `latest` tag is applied to
# the generated references at all. ossf/scorecard-action's
# `results_format:` names the report format the scanner writes
# (caller selecting a non-SARIF format produces no SARIF for the
# upload gate to consume -- the exact analogue of the already-gated
# trivy `format:` and anchore `output-format:`), and its
# `publish_results:` decides whether the results are published to
# the OpenSSF dashboard (the result-delivery analogue of the
# already-gated codeql `upload:`). All seven passed this audit with
# zero errors while the runner materialised a caller-selected
# checkout slice, tagged images with caller affixes, and muted or
# published the Scorecard report unscreened on the shared
# self-hosted pool. All seven now hold to the same sanctioned set
# (static selections stay legitimate; a template author pinning
# `sparse-checkout: src`, `prefix: v` or `results_format: sarif`
# is a deliberate gate, while a caller expression choosing them is
# unscreened selection); keys stay matched case-insensitively, the
# hyphen/underscore twins (sparse_checkout,
# sparse_checkout_cone_mode, results-format, publish-results)
# derive mechanically (`prefix:`/`suffix:`/`latest:` are spaceless,
# so they have no separator twin), and the shared function already
# covers job-level reusable-call with: and composite steps.
# The remaining actions/checkout spellings are the same checkout-selection
# hole one input name over from the already-gated `sparse-checkout:` on
# the same action. Its `filter:` names the partial-clone blob filter the
# fetch applies (`filter: blob:none` downloads no blobs at all, so the
# later run: verification steps check an empty tree and pass vacuously;
# the object-selection twin of the already-gated path selection), its
# `fetch-tags:` decides whether tags are fetched alongside the ref, its
# `set-safe-directory:` toggles git's safe.directory ownership check
# (caller disabling it masks a poisoned workspace on the shared pool),
# and its `ssh-strict:`/`ssh-user:` select SSH host-key verification and
# the SSH identity the clone runs as (caller selecting `ssh-strict:
# false` or an arbitrary user rewrites the clone's trust/identity before
# any validating run: script can screen it -- `show-progress:` rides
# along as the same unscreened checkout toggle). All six passed this
# audit with zero errors while the runner materialised a caller-selected
# object slice, fetched caller-selected tags and cloned with
# caller-selected SSH verification/identity unscreened. All six now hold
# to the same sanctioned set (static selections stay legitimate; a
# template author pinning `filter: blob:limit=1mb` or `ssh-strict:
# true` is a deliberate gate, while a caller expression choosing them is
# unscreened selection); keys stay matched case-insensitively, the
# hyphen/underscore twins (fetch_tags, set_safe_directory,
# show_progress, ssh_strict, ssh_user) derive mechanically (`filter:`
# is spaceless, so it has no separator twin), and the shared function
# already covers job-level reusable-call with: and composite steps.
# The remaining pinned-action destination spellings are the same
# unscreened-selection hole one input name over from gated neighbours
# on their own actions. docker/login-action's `server:` names the
# registry host the login action authenticates against (the
# registry-host twin of the already-gated `registry:`/`registry-url:`
# on the docker and setup actions, one input name over from the
# already-gated `username:`/`password:` pair on the same action --
# caller selecting the host redirects the job's registry credentials
# to a caller-chosen endpoint before any validating run: script can
# screen it); pnpm/action-setup's `store-dir:` names the pnpm store
# directory the setup installs into (the install-directory twin of
# the already-gated `dest:` on the same action, one input name
# over); github/codeql-action/init's `external-repository-queries:`
# names the query packs fetched from the caller-named external
# repository and executed as CodeQL code (the external-query twin
# of the already-gated `queries:`/`packs:` on the same action, one
# input name over from the already-gated
# `external-repository-token:`); and github/codeql-action/analyze's
# `gist-id:` names the gist the SARIF report is uploaded to (the
# gist-destination twin of the already-gated `comment-id:`). All
# four passed this audit with zero errors while the runner
# materialised a caller-selected store, authenticated against a
# caller-selected registry host, executed caller-selected external
# queries and uploaded the report to a caller-selected gist
# unscreened. All four now hold to the same sanctioned set (static
# selections stay legitimate; a template author pinning `server:
# docker.io` or `store-dir: store` is a deliberate gate, while a
# caller expression choosing them is unscreened selection); keys
# stay matched case-insensitively, the hyphen/underscore twins
# (store_dir, external_repository_queries, gist_id) derive
# mechanically (`server:` is spaceless, so it has no separator
# twin), and the shared function already covers job-level
# reusable-call with: and composite steps.
# The credential-lifecycle, cloud-selection and toolchain-binary
# spellings are the same unscreened-selection hole one input name
# over from gated neighbours on their own actions.
# actions/create-github-app-token's `skip-token-revoke:` decides
# whether the minted app token is revoked when the job ends (a
# caller expression selecting false leaves a valid installation
# token on the shared self-hosted runner after the job -- the
# credential-persistence twin of the already-gated checkout
# `persist-credentials:` gate, one input name over from the
# already-gated `app-id:`/`installation-id:` pair on the same
# action); docker/login-action's `logout:` decides whether the
# registry login is cleaned up (caller selecting false leaves the
# job's registry credentials in the docker config on the shared
# pool, one input name over from the already-gated
# `server:`/`registry:` pair on the same action); azure/login's
# `environment:` selects the Azure cloud the login authenticates
# against (the cloud twin of the already-gated docker/login
# `server:`); google-github-actions/auth's `token-format:`
# selects the credential token format the action hands the job
# (access_token vs id_token, next to the already-gated
# `credentials:`/`create_credentials_file:` pair on the same
# action); and the setup actions' `architecture:` selects the CPU
# architecture of the toolchain binary the setup downloads and
# executes (the binary-selection analogue of the already-gated
# `driver:` builder selection). All five passed this audit with
# zero errors while the runner executed a caller-selected
# toolchain, delivered a caller-selected token format and kept
# caller-selected credentials alive on the shared pool
# unscreened. All five now hold to the same sanctioned set (static
# selections stay legitimate -- a template author pinning
# `logout: true` or `token-format: access_token` is a deliberate
# gate, while a caller expression choosing them is unscreened
# selection); keys stay matched case-insensitively, the
# hyphen/underscore twins (skip_token_revoke, token_format)
# derive mechanically (`logout:`/`environment:`/`architecture:`
# are spaceless, so they have no separator twin), and the shared
# function already covers job-level reusable-call with: and
# composite steps. None of the five is credential material itself
# (see the credential-list note below, which keeps them out of
# that presence ban), so the weaker sanctioned set -- not the
# presence ban -- is the hold.
# The toolchain version-channel spellings are the same unscreened
# binary-selection hole one input name over from the already-gated
# `architecture:` above, on the same setup actions. The setup
# actions' `check-latest:` decides whether the newest matching
# toolchain revision resolves instead of the pinned one,
# setup-java's `distribution:` selects which JDK distribution
# binary is downloaded and executed (temurin vs zulu vs graalvm vs
# ...), setup-dotnet's `dotnet-quality:` selects the GA/preview
# quality band of the SDK binary, setup-python's
# `allow-prereleases:` selects whether pre-release interpreter
# binaries are eligible, and setup-node's `lts:` selects the LTS
# version channel (lts/*, a named LTS line, or latest) the Node
# binary is resolved from. All five passed this audit with zero
# errors while the runner downloaded and executed a
# caller-selected toolchain revision/channel on the shared
# self-hosted pool unscreened. All five now hold to the same
# sanctioned set (static selections stay legitimate -- a template
# author pinning `distribution: temurin` or `dotnet-quality: GA`
# is a deliberate gate, while a caller expression choosing them
# is unscreened selection); keys stay matched case-insensitively,
# the hyphen/underscore twins (check_latest, dotnet_quality,
# allow_prereleases) derive mechanically (`distribution:`/`lts:`
# are spaceless, so they have no separator twin), and the shared
# function already covers job-level reusable-call with: and
# composite steps. None of the five is credential material itself
# (see the credential-list note below, which keeps them out of
# that presence ban), so the weaker sanctioned set -- not the
# presence ban -- is the hold.
# The toolchain binary-selection spellings are the same unscreened
# binary-selection hole one input name over from the already-gated
# version-channel and architecture spellings above, on the same
# setup actions. setup-node's `allow-alpha:` admits alpha
# (pre-release) Node binaries when no stable release matches -- the
# exact twin of setup-python's already-gated `allow-prereleases:`;
# setup-dotnet's `dotnet-channel:` selects the release channel
# (STS/LTS/a feature band) the SDK binary resolves from -- the twin
# of the already-gated `dotnet-quality:`/`lts:` channels -- and its
# `workloads:` selects the additional SDK workloads (wasm-tools /
# maui / aspire) the action installs; astral-sh/setup-uv's
# `python-arch:` selects the Python build architecture -- the twin
# of the already-gated `architecture:` -- setup-python's
# `freethreaded:` selects the freethreaded interpreter build, and
# setup-java's `java-package:` selects the JDK/JRE package type
# downloaded and its `mvn-toolchain-vendor:` selects the Maven
# toolchain vendor alias -- the twins of the already-gated
# `distribution:`. setup-uv's `download-from-astral-mirror:` selects
# the Astral mirror host the version manifest and uv release
# archives download from -- the twin of the already-gated `mirror:`
# on the setup-node/setup-python actions -- and its `manifest-file:`
# names the URL of the version manifest the action downloads to
# resolve the uv binary -- a network destination twin of the
# already-gated `source-url:`/`go-download-base-url:`. setup-uv's
# `checksum:` supplies the expected SHA-256 the downloaded uv binary
# is verified against and `require-checksums:` makes that
# verification mandatory, while setup-java's `verify-signature:`
# enforces JDK signature verification and
# `verify-signature-public-key:` supplies the keys the download is
# verified against -- caller-selected expected checksums, mutable
# verification requirements and replacement signing keys are the
# same which-verification-runs hole already gated for the scanner
# and Lean check families, on the toolchain downloads. setup-uv's
# `venv-path:` names the venv path the action creates -- the
# filesystem-destination twin of the already-gated `uv-venv:` -- and
# setup-java's `server-password-env-var:`/
# `server-username-env-var:`/`gpg-passphrase-env-var:` name the
# environment variables whose values the action hands off as the
# Maven server credentials and the GPG key passphrase -- the
# env-var-name twins of the already-gated `server-password:`/
# `gpg-passphrase:` credential inputs, one indirection from the
# material itself. All seventeen passed this audit with zero errors
# while the runner downloaded and executed a caller-selected
# toolchain binary or build flavour, verified it against a
# caller-selected checksum/key (or not at all), and handed off
# caller-named environment values as credential material on the
# shared self-hosted pool unscreened. All seventeen now hold to the
# same sanctioned set (static selections stay legitimate -- a
# template author pinning `allow-alpha: false` or
# `verify-signature: true` is a deliberate gate, while a caller
# expression choosing them is unscreened selection); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (allow_alpha, dotnet_channel, python_arch,
# download_from_astral_mirror, manifest_file, venv_path,
# require_checksums, java_package, mvn_toolchain_vendor,
# verify_signature, verify_signature_public_key,
# server_password_env_var, server_username_env_var,
# gpg_passphrase_env_var) derive mechanically (`workloads:`/
# `freethreaded:`/`checksum:` are spaceless, so they have no
# separator twin), and the shared function already covers
# job-level reusable-call with: and composite steps. None of the
# seventeen is credential material itself (see the credential-list
# note below, which keeps them out of that presence ban), so the
# weaker sanctioned set -- not the presence ban -- is the hold.
# The API-host / download-server / check-muting / SARIF-attestation /
# bake / BuildKit-config spellings are the same unscreened holes one
# input name over from already-gated neighbours on other actions:
# actions/github-script's `base-url:` names the GitHub REST API base
# URL the action connects to -- the exact twin of the already-gated
# `github-api-url:` on create-github-app-token and the checkout
# `github-server-url:` ban (caller-selected API host redirects the
# script's token-authenticated calls); astral-sh/setup-uv's
# deprecated `server-url:` names the server the uv binary downloads
# from -- the twin of the already-gated `mirror:`/
# `download-from-astral-mirror:` on the same action;
# github/codeql-action/analyze's `skip-queries:` builds the database
# but runs no queries, so no results are ever produced -- the
# which-checks-run false-green family already gated for scanner
# `scanners:`/`queries:` and Lean `build:`/`test:`, one input name
# over -- and its `post-processed-sarif-path:` names the SARIF
# output path, the destination twin of the already-gated
# `sarif_file:`/`checkout_path:`; actions/attest's `subject-path:`/
# `predicate-path:` name the attested and predicate files read,
# `predicate:` the inline predicate JSON published in the
# attestation, `predicate-type:` the attestation type minted and
# `push-to-registry:` whether it is published to the registry --
# caller-selected attested file, attestation content/type and
# delivery, one action over from the already-gated
# `subject-name:`/`subject-digest:` pair; docker/bake-action's
# `workdir:` is the spaceless twin of the already-gated
# `working-directory:`; docker/setup-buildx-action's
# `config-inline:` is the inline BuildKit daemon config -- the
# unprefixed twin of the already-gated `buildkitd-config-inline:`
# on the same action, deciding registry mirrors and builder
# behaviour. All eleven passed this audit with zero errors while
# the runner sent its API token to a caller-chosen host, downloaded
# and executed a caller-selected toolchain binary, reported a
# caller-muted scan green, attested and published caller-selected
# content, and ran bake/buildx under caller-selected directory/
# daemon config, all applied before any validating run: script can
# screen them. All eleven now hold to the sanctioned set (static
# selections stay legitimate -- a template author pinning
# `base-url: https://api.github.com` or `skip-queries: false` is a
# deliberate gate, while a caller expression choosing them is
# unscreened selection); keys stay matched case-insensitively, the
# hyphen/underscore twins (base_url, server_url, skip_queries,
# post_processed_sarif_path, subject_path, predicate_path,
# predicate_type, push_to_registry, config_inline) derive
# mechanically (`predicate:`/`workdir:` are spaceless, so they have
# no separator twin), and the shared function already covers
# job-level reusable-call with: and composite steps.
# The CodeQL analyze/init selection spellings are the same holes one
# action over again, on the same github/codeql-action steps already
# gated for `skip-queries:`/`post-processed-sarif-path:` above.
# analyze's `ref:` selects the branch the analysis checks out and
# its `sha:` the commit it runs over -- the code-source/revision
# twins of the already-banned checkout `ref:` (caller-selected code
# at a caller-selected revision, executed by the analysis the
# runner then runs) -- its `matrix:` carries the JSON analysis
# matrix the action expands into database configurations (the
# expression-selected matrix fan-out the strategy gate already bans
# one field over, through the with: channel), its `expect-error:`
# tells the action to treat a failing analysis as success (failure
# masking, the continue-on-error twin -- a red scan reported
# green), and its `check_name:` names the check run the results are
# published under (caller-chosen check identity that can shadow a
# required check), while init's `debug-artifact-name:`/
# `debug-database-name:` name the debug artifact/database the
# action writes (the artifact-name twins). All seven passed this
# audit with zero errors while the runner analyzed caller-selected
# code at a caller-selected revision, published under a
# caller-chosen check name, and masked a failing scan green, all
# applied before any validating run: script can screen them. All
# seven now hold to the sanctioned set (static selections stay
# legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins (expect_error, check-name,
# debug_artifact_name, debug_database_name) derive mechanically
# (`ref:`/`sha:`/`matrix:` are spaceless, so they have no separator
# twin), and the shared function already covers job-level
# reusable-call with: and composite steps.
# The attestation, artifact-download and AWS profile/account
# spellings are the same holes one input name over from
# already-gated neighbours, on three more pinned actions. See
# the self-test note for the full per-input rationale; in
# short, actions/attest's `subject-checksums:`/`sbom-path:`
# read caller-selected subject files, actions/download-
# artifact's `artifact-ids:` selects artifacts by ID and its
# `digest-mismatch:` masks a digest failure, and
# configure-aws-credentials' `aws-profile:`/
# `allowed-account-ids:`/`force-skip-oidc:` select the
# credential profile, the accepted accounts and whether OIDC
# federation is skipped. All fourteen now hold to the
# sanctioned set (static selections stay legitimate); keys
# stay matched case-insensitively, the hyphen/underscore
# twins derive mechanically, and the shared function already
# covers job-level reusable-call with: and composite steps.
# The direct toolchain version-selection and artifact/cache
# lifecycle spellings are the same binary-selection hole one
# input name over from the already-gated `*-version-file:`
# manifest inputs on the same setup actions. See the
# self-test note for the full per-input rationale; in short,
# the setup actions' direct `python-version:`/`go-version:`/
# `java-version:`/`dotnet-version:`/`ruby-version:`/
# `php-version:` inputs name the toolchain binary the action
# downloads and the runner then executes (the direct twin of
# the already-gated manifest-file spellings), upload-
# artifact's `overwrite:` decides whether an existing
# artifact of the same name is replaced by the caller-
# selected upload and its `retention-days:` sets how long
# the uploaded artifact is kept, and cache's `save-always:`
# decides whether the cache is saved even when the key
# already exists, letting a caller replace a trusted cache
# entry later jobs restore and execute. All nine passed
# this audit with zero errors while the runner downloaded
# and executed caller-selected toolchain binaries, replaced
# or short-lived caller-selected artifacts, and force-saved
# a caller-selected cache entry unscreened. All nine now
# hold to the sanctioned set (static selections stay
# legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins derive mechanically, and the
# shared function already covers job-level reusable-call
# with: and composite steps. setup-node's `node-version:`
# stays out on purpose: the shared node reusable wires it
# to `${{ inputs.node-version }}` whose default the
# per-workflow contract pins to "24" (the sanctioned
# fromJSON(inputs.runs-on) class), and the bare
# `version:`/`cache:` spellings stay out for the
# pnpm/setup-node wiring collision already documented
# above.
ACTION_WITH_DESTINATION_KEYS_BASE = %w[path dest cache-local-path tool-dir tool-bin-dir working-directory uv-venv node-version-file python-version-file package_json_file registry-url context dockerfile cache-from cache-to file outputs secret-files tags build-args build-contexts registry go-version-file jdkfile global-json-file images bake-file endpoint package-json-file cache_local_path version-file settings-path cache-directory source-url github-api-url files asset_path name pattern repository run-id body_path body-path tag_name target_commitish issue-number upload_url builder platforms go-download-base-url install-dir target network driver flavor branch base comment-id asset_name subject-name subject-digest image output-file config-file db-location http-proxy image-ref scan-ref cache-dir docker-host sbom vex config output template trivy-config input tf-vars trivyignores ignore-policy skip-dirs skip-files artifact-name severity exit-code severity-cutoff fail-build scan-type scanners security-checks vuln-type ignore-unfixed format limit-severities-for-sarif skip-setup-trivy tools languages queries quality-queries packs registries build-mode analysis-kinds source-root auto-config build test lint mk_all-check leanchecker nanoda axiom-audit mk_all-args test-args lint-args leanchecker-args nanoda-allow-sorry axiom-audit-allow axiom-audit-root lake-package-directory sarif_file sarif-file upload category checkout_path body-file docker-image target-file command args push load pull provenance attests skip-db-update skip-java-db-update skip-policy-update output-format only-fixed image-digest if-no-files-found driver-opts buildkitd-flags buildkitd-config buildkitd-config-inline mirror cosign-release output-dir run_install enable-cache fail_on_unmatched_files include-hidden-files create_credentials_file cleanup_credentials output-credentials no-cache severity-threshold fail-on-issues results_file jdk-file java-version-file mvn-repositories mvn-plugin-repositories mvn-mirrors iidfile metadata-file output-env-credentials cache-package-directories add-hosts allow sts-endpoint web-identity-token-file always-auth source set vars targets bake-target labels annotations call no-cache-filters allow-unsafe-pr-checkout sparse-checkout sparse-checkout-cone-mode prefix suffix latest results_format publish_results filter fetch-tags set-safe-directory show-progress ssh-strict ssh-user server store-dir external-repository-queries gist-id skip-token-revoke logout environment token-format architecture check-latest distribution dotnet-quality allow-prereleases lts allow-alpha dotnet-channel workloads python-arch freethreaded download-from-astral-mirror manifest-file venv-path checksum require-checksums java-package mvn-toolchain-vendor verify-signature verify-signature-public-key server-password-env-var server-username-env-var gpg-passphrase-env-var base-url server-url skip-queries post-processed-sarif-path subject-path predicate-path predicate predicate-type push-to-registry workdir config-inline ref sha matrix expect-error check_name debug-artifact-name debug-database-name subject-checksums sbom-path subject-version create-storage-record show-summary artifact-ids merge-multiple skip-decompress digest-mismatch aws-profile allowed-account-ids force-skip-oidc unset-current-credentials use-existing-credentials python-version go-version java-version dotnet-version ruby-version php-version overwrite retention-days save-always toolchain python-preference lookup-only lean4checker php-version-file ini-file extensions ini-values coverage rubygems bundler bundler-cache windows-toolchain self-hosted cache-version pip-version dotnet-runtime syft-version grype-version].freeze
# The toolchain-selection and cache lookup-only spellings are the
# same binary-selection / cache-lifecycle holes one input name over
# from already-gated neighbours, on the three toolchain/cache
# actions the estate pins. leanprover/lean-action's `toolchain:`
# names the Lean toolchain the action downloads and the runner
# then executes -- the binary-selection twin of the already-gated
# direct `*-version:` inputs one action over, and notably absent
# from the lean-action remaining-spellings exclusion above (which
# enumerates only use-github-cache:/use-mathlib-cache:/
# check-reservoir-eligibility:/reinstall-transient-toolchain:/
# lean4checker: and the bare version:/cache: collisions) -- so
# `toolchain: ${{ inputs.toolchain }}` passed this audit with
# zero errors while the runner downloaded and executed a
# caller-selected toolchain binary. astral-sh/setup-uv's
# `python-preference:` selects which Python installation the
# action resolves (only-managed/managed/system/only-system) --
# the installation-selection twin of its already-gated
# `python-version:` one input name over on the same action -- so
# `python-preference: ${{ inputs.preference }}` selected a
# caller-chosen Python installation unscreened. actions/cache's
# `lookup-only:` decides whether the cache is only looked up and
# never saved -- the cache-lifecycle twin of the already-gated
# `save-always:` one input name over on the same action -- so
# `lookup-only: ${{ inputs.lookup }}` changed cache save
# behaviour unscreened. All three passed with zero errors before
# any validating run: script could screen them. All three now
# hold to the sanctioned set (static selections stay legitimate);
# keys stay matched case-insensitively, the hyphen/underscore
# twins derive mechanically (`toolchain:` is spaceless, so it
# has no separator twin), and the shared function already covers
# job-level reusable-call with: and composite steps.
# The lean-action deprecated-alias spelling is the same
# which-checks-run hole the lean-action verification gate
# above closes, through an alias rather than a new input:
# leanprover/lean-action's `lean4checker:` is the deprecated
# alias of the already-gated `leanchecker:` (the action still
# resolves the alias to the same checker switch), so
# `lean4checker: ${{ inputs.lean4checker }}` with a caller
# false mutes the environment checker that re-checks the
# elaborated terms while the gated `leanchecker:` spelling
# stays unset -- the exact false-green loss already banned
# for scanner check selection, fail-fast interpolation,
# job-level if: and continue-on-error, through the alias the
# gate never inspected (the lean-action remaining-spellings
# exclusion above named it and left it out). It passed this
# audit with zero errors while a caller expression muted the
# Lean checker unscreened. It now holds to the sanctioned set
# (static selections stay legitimate); keys stay matched
# case-insensitively (`lean4checker:` is spaceless, so it has
# no separator twin), and the shared function already covers
# job-level reusable-call with: and composite steps.
# The remaining setup-php/setup-ruby spellings are the same
# binary/config-selection holes one action over from the
# already-gated setup spellings above, on the two pinned setup
# actions whose non-version inputs were never swept.
# shivammathur/setup-php's `php-version-file:` names the file
# the action reads the PHP version from -- the exact analogue
# of the already-gated node/python/go `*-version-file:` inputs
# it was never swept alongside -- its `ini-file:` names the
# base php.ini the action reads (the config-file twin of the
# already-gated `config-file:`), its `extensions:` names the
# PHP extensions installed (native binaries the interpreter
# then loads) and its `coverage:` names the coverage driver
# installed (xdebug/pcov/none) -- the binary-selection twins
# of the already-gated `workloads:`/`tools:`, and its
# `ini-values:` names the php.ini values the action writes
# (interpreter configuration deciding which files the
# interpreter loads, the config-content twin of the
# already-gated bake `vars:`/`set:`). ruby/setup-ruby's
# `rubygems:`/`bundler:` name the RubyGems/Bundler versions the
# action downloads and executes (`gem update --system` and the
# Bundler install -- the version-binary twins of the
# already-gated direct `*-version:` inputs), its
# `bundler-cache:` runs `bundle install` (executing the
# Gemfile's dependency code and caching the result) and its
# `cache-version:` keys that cache -- the execution/cache-
# lifecycle twins of the already-gated `save-always:`/
# `lookup-only:` -- its `windows-toolchain:` selects the
# MSYS2/build-tool toolchain installed or none (the toolchain-
# install twin of the already-gated `distribution:`) and its
# `self-hosted:` selects the prebuilt-vs-source-built Ruby
# binary flavour (the binary-flavour twin of the already-gated
# `architecture:`). All eleven passed this audit with zero
# errors while the runner downloaded and executed
# caller-selected toolchain binaries and extensions, read
# caller-selected version/ini files, wrote caller-selected
# interpreter configuration and ran `bundle install`
# unscreened. All eleven now hold to the sanctioned set
# (static selections stay legitimate); keys stay matched
# case-insensitively, the hyphen/underscore twins
# (php_version_file, ini_file, ini_values, bundler_cache,
# windows_toolchain, self_hosted, cache_version) derive
# mechanically (`extensions:`/`coverage:`/`rubygems:`/
# `bundler:` are spaceless, so they have no separator twin),
# and the shared function already covers job-level
# reusable-call with: and composite steps. setup-php's
# `tools:` needs no entry: the exact name is already in the
# list above via codeql-action/init's `tools:`, and setup-
# ruby/php `token:`/`github-token:` stay in the credential
# presence ban below, not this sanctioned set.
# The remaining toolchain/scanner binary-version spellings are
# the same binary-selection hole one input name over from the
# already-gated direct `*-version:` inputs, on the pinned
# toolchain and scanner actions whose non-version inputs were
# never swept for a version selector. actions/setup-python's
# `pip-version:` names the pip version the action installs with
# Python (documented as "Used to specify the version of pip to
# install with the Python" -- a binary the runner then executes
# on every install), actions/setup-dotnet's `dotnet-runtime:`
# names the .NET runtime version(s) the action downloads and
# installs (the runtime-binary twin of its already-gated
# `dotnet-version:`), anchore/sbom-action's `syft-version:`
# names "The version of Syft to use" and anchore/scan-action's
# `grype-version:` names "A specific version of Grype to
# install" -- the scanner-binary twins of the already-gated
# scanner version pins. All four passed this audit with zero
# errors while the runner downloaded and executed caller-
# selected pip, .NET runtime and scanner binaries unscreened.
# All four now hold to the sanctioned set (static selections
# stay legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins (pip_version, dotnet_runtime,
# syft_version, grype_version) derive mechanically, and the
# shared function already covers job-level reusable-call with:
# and composite steps. The bare `version:` spellings stay out
# on purpose: they collide with legitimate wiring in the shared
# reusables themselves (pnpm/action-setup's version from a
# validating run-step's outputs, setup-node's cache mode), the
# same collision class already exempted for cache
# key/restore-keys/cache-dependency-path above.
# Separator twins of the destination keys (see the CodeQL
# result-delivery note above): the runner resolves `with:` names to
# the same INPUT_* hand-off regardless of hyphen vs underscore
# (the already-gated package_json_file/package-json-file,
# cache_local_path/cache-local-path, sarif_file/sarif-file and
# body_path/body-path pairs prove it), so every hyphen/underscore
# variant of a listed destination key is held to the same sanctioned
# set mechanically instead of lagging one twin per change (112
# remaining twins, e.g. registry_url, working_directory,
# output_file, config_file, source_root, checkout-path). Matches
# stay exact after downcasing, never substring or prefix matches,
# so longer non-destination names stay legitimate.
ACTION_WITH_DESTINATION_KEYS = (
  ACTION_WITH_DESTINATION_KEYS_BASE +
  ACTION_WITH_DESTINATION_KEYS_BASE.flat_map { |k| [k.gsub("-", "_"), k.gsub("_", "-")] }.uniq
).freeze

def action_with_destination_errors(label, with_node, context)
  return [] unless with_node.is_a?(Hash)

  with_node.filter_map do |key, value|
    canonical = key.to_s.downcase
    next unless ACTION_WITH_DESTINATION_KEYS.include?(canonical)

    flagged = collect_strings(value).any? do |s|
      stripped = SANCTIONED_DEFAULTS_WORKING_DIRECTORY_EXPRS.reduce(s.to_s) { |acc, expr| acc.gsub(expr, "") }
      stripped.include?("${{")
    end
    next unless flagged

    "#{label}: #{context} with: #{canonical} must not interpolate unvalidated ${{ }} expressions (caller-selected action destination writes/restores outside the job workspace on the shared self-hosted runner, before any validating run script can screen it)"
  end
end

# Action `with:` inputs that carry credential material (`token:`,
# `github-token:`, `ssh-key:`/`ssh-known-hosts:`, `password:`,
# `credentials:`, `access-token:`, `api-key:`, `client-secret:`,
# `aws-access-key-id:`/`aws-secret-access-key:`/`aws-session-token:`,
# `ssh-private-key:`/`private-key:`, `secrets:`/`secret-envs:`/`ssh:`,
# `github-pat:`/`token-setup-trivy:`/`registry-password:`/`app-private-key:`,
# `github_token:` (underscore twin)/`branch-token:`)
# are the same pre-action hole one
# field over from the destination gate above: the action writes the
# material to the runner (setup-node writes its token into .npmrc for
# private registries, github-script plumbs github-token into its toolkit
# context, docker/login writes username/password into the docker client
# config, any ssh-capable action writes key/known-hosts files,
# google-github-actions/auth writes a service-account JSON `credentials:`
# key file, configure-aws-credentials exports the aws-* key triple into
# the job env/config, webfactory/ssh-agent loads an `ssh-private-key:`
# into the ssh-agent, scanners like snyk take an `api-key:`, azure/login
# takes a `client-secret:`) before any validating run: script can screen
# it, on a shared self-hosted pool whose filesystem and configs outlive
# the job. The checkout gate bans `token:`/`ssh-key:` for
# actions/checkout only, so a template spelling `token: ${{ inputs.npm-token }}`
# on a pinned setup-node step, `github-token:` on github-script, or
# `password:` on docker/login passed this audit with zero errors while
# the runner received caller-supplied credential material unscreened --
# the same credential hole the checkout field ban closed, through every
# other action. The five original names were the common spellings, not
# the whole class: the same template spelling `credentials: ${{ inputs.gcp-key }}`
# on google-github-actions/auth, `aws-secret-access-key: ${{ inputs.aws-secret }}`
# on configure-aws-credentials, `ssh-private-key: ${{ inputs.ssh-key }}` on
# webfactory/ssh-agent, `api-key:` on a scanner, `client-secret:` on
# azure/login or `access-token:`/`private-key:` on build-push's
# `secrets:` (inline key=value secret material the builder exposes to
# the build) or `secret-envs:` (names of job env vars whose values
# become build secrets) or `ssh:` (ssh key/agent material the builder
# registers for `RUN --mount=type=ssh` instructions) on any other
# credential-taking action passed with zero errors while the runner received the
# same caller-supplied credential material unscreened, one input name
# over. The cloud/ signing spellings were still not exhausted: the same
# template spelling `credentials_json:` (underscore -- the exact input
# name google-github-actions/auth documents, one input name over from
# the already-gated `credentials:`) delivers the service-account JSON
# the action writes to its credentials file, `creds:` on azure/login
# (the umbrella credential JSON that alternative -- the same action
# also takes the already-gated `client-secret:`, one input name over)
# and `gpg-private-key:`/`gpg-passphrase:`/`server-password:` on
# actions/setup-java (private GPG key material the action imports into
# the keyring to sign artifacts, its passphrase, and the Maven server
# password written into settings.xml, one input name over from the
# already-gated `ssh-private-key:`/`password:` material on the auth
# actions) passed with zero errors while the runner received the same
# caller-supplied credential material unscreened. The federation /
# principal-selection spellings are the same hole one step further:
# aws-actions/configure-aws-credentials' `role-to-assume:` names the
# IAM role whose credentials the action assume-roles via STS and
# exports to the job env/config (caller-selected privilege scope, one
# input name over from the already-gated aws-* key triple on the same
# action) and its `audience:` names the STS audience the OIDC
# federation is validated against, while
# google-github-actions/auth's `workload_identity_provider:` names the
# Workload Identity Federation provider the action federates with to
# mint its credentials and its `service_account:` names the service
# account whose token is minted (caller-selected trust/principal, one
# input name over from the already-gated `credentials:`/
# `credentials_json:` on the same action). All four passed this audit
# with zero errors while the action minted and wrote credentials for
# a caller-chosen principal to the shared runner before any
# validating run: script could screen the selection. The
# session-privilege and app-principal spellings are the same hole
# one step further: configure-aws-credentials' `inline-session-
# policy:` (the caller-selected inline IAM policy document attached
# to the assumed-role session) and its `managed-policy-arns:` (the
# caller-selected managed policy ARNs attached to that session)
# decide how much privilege the minted session credentials carry --
# caller-selected privilege scope exactly like the already-gated
# role-to-assume: one input name over on the same action -- while
# azure/login's `tenant-id:`/`client-id:`/`subscription-id:` select
# the Azure tenant, app registration and subscription whose
# credentials the action fetches (caller-selected trust/principal,
# one input name over from the already-gated creds:/client-secret:
# on the same action) and actions/create-github-app-token's
# `app-id:` selects the GitHub App whose installation token the
# action mints from the app private key (caller-selected principal,
# one input name over from the already-gated private-key: and
# github-api-url: on the same action). All six passed this audit
# with zero errors while the action minted and wrote credentials
# for a caller-chosen principal, or a caller-chosen privilege
# attachment on one, to the shared runner before any validating
# run: script could screen the selection. The
# minted-credential scope spellings are the same hole one step further
# still, and one of them is not an exact name at all. First, the exact
# spellings one input name over from gated neighbours on the same
# actions: configure-aws-credentials' `managed-session-policies:`
# (its action.yml documents managed *session* policies -- the list of
# managed policy ARNs attached to the assumed-role session, the real
# spelling beside the already-gated `managed-policy-arns:`) decides
# how much privilege the minted session carries, exactly like
# `inline-session-policy:` one input name over on the same action;
# google-github-actions/auth's `delegates:` (additional service
# account emails for impersonation in the chain), its
# `access_token_scopes:` (the OAuth scopes included in the generated
# token -- caller-selected privilege scope of the minted token) and
# its `access_token_subject:` (the email of a user to impersonate for
# Domain-Wide Delegation -- caller-selected principal) do the same
# for the GCP token the action mints and writes to the credentials
# file, one input name over from the already-gated
# `workload_identity_provider:`/`service_account:` on the same action,
# while its `id_token_audience:` (the audience of the generated ID
# token) is the separator twin of the already-gated `audience:` on
# the same action; azure/login's `auth-type:` (SERVICE_PRINCIPAL vs
# IDENTITY -- which principal type's credentials the action fetches)
# is one input name over from the already-gated `client-id:`/
# `tenant-id:` on the same action; actions/create-github-app-token's
# `repositories:` (the repositories the installation token is granted
# access to) and `enterprise:` (the enterprise account where the app
# is installed, mutually exclusive with `owner:`/`repositories:`)
# select the resource/principal scope of the minted installation
# token, one input name over from the already-gated `app-id:` on the
# same action; and docker/login-action's `registry-auth:` (raw
# authentication to registries, defined as YAML objects -- credential
# material in object form, beside the already-gated
# `username:`/`password:` pair) and its `scope:` (the scope for the
# authentication token) are the same credential hole on the docker
# login action. All ten passed this audit with zero errors while the
# action minted and wrote credentials for a caller-chosen principal,
# resource scope or privilege attachment -- or raw registry
# authentication -- to the shared runner before any validating
# run: script could screen the selection. Second, and a different
# shape again: create-github-app-token's token permission levels are
# not one input but a `permission-*` family (`permission-contents:`,
# `permission-issues:`, `permission-organization-administration:`,
# and roughly sixty more in its action.yml, each "the level of
# permission to grant the access token", read/write/admin) -- the
# same caller-selected privilege scope as `managed-session-policies:`
# one action over, except an exact-name list lags every new
# permission the action adds, the same lag class this whole series
# of extensions has been closing one name at a time. The gate
# therefore also flags any `permission-` prefixed input name, matched
# case-insensitively like every other key; a `permission-` input can
# only be a token-permission level selection, so the prefix shape has
# no legitimate non-credential instance to false-positive on. Keys
# are matched case-insensitively (action input names are
# case-insensitive, exactly like the checkout keys above) and the ban
# is on presence, not interpolation, matching the checkout gate: no
# shared template needs to set any action token (every action's
# default sourcing / the job's own secrets wiring suffices), and a
# hardcoded token is as much runner credential material as an
# interpolated one. The scanner token spellings are the same hole
# one action over again: aquasecurity/trivy-action's `github-pat:`
# (the GitHub Personal Access Token the action submits the SBOM
# with to the Dependency Snapshot API, one input name over from the
# already-gated `github-token:` on every other action) and its
# `token-setup-trivy:` (the token the setup-trivy call fetches the
# Trivy release with, the bare neighbour of the already-gated
# `token:`), and anchore/sbom-action's `registry-password:` (the
# registry password the action authenticates with to pull the
# artifact, the exact analogue of the already-gated `password:` on
# docker/login-action, one action over) passed this audit with zero
# errors while the runner received the same caller-supplied
# credential material unscreened. All three now hold to the same
# presence ban; keys stay matched case-insensitively and the shared
# function already covers job-level reusable-call with: and
# composite steps. The app private key is the same hole one input
# name over again, with a longer-lived payload: actions/create-
# github-app-token's `app-private-key:` is the PEM private key of
# the GitHub App whose installation token the action mints -- the
# `app-` prefixed neighbour of the already-gated `private-key:`,
# one input name over from the already-gated `app-id:` on the same
# action. `app-private-key: ${{ inputs.key }}` passed this audit
# with zero errors while the runner received the App's long-lived
# private key unscreened -- a key that mints installation tokens
# far beyond the run, unlike the short-lived session credentials
# every other action above handles. It now holds to the same
# presence ban; keys stay matched case-insensitively and the shared
# function already covers job-level reusable-call with: and
# composite steps. The underscore twin and the branch-push token are
# the same hole one input name over again: actions/upload-release-
# asset spells its GitHub API token `github_token:` (underscores --
# the exact input name its action.yml documents, one separator away
# from the already-gated `github-token:` on every other action), so
# `github_token: ${{ inputs.github-token }}` passed this audit with
# zero errors while the runner received the release-upload token
# unscreened; and peter-evans/create-pull-request's `branch-token:`
# is the token the action pushes the pull-request branch with
# (defaulting to its own already-gated `token:` input), so
# `branch-token: ${{ inputs.branch-token }}` received the same
# caller-supplied credential material one action over. Both now
# hold to the same presence ban; keys stay matched
# case-insensitively and the shared function already covers
# job-level reusable-call with: and composite steps. The
# registry-credentials input is the same hole one input name
# over again, with a longer-lived payload: anchore/scan-action
# and anchore/sbom-action spell the container-registry
# authentication blob `registry-credentials:` (the exact
# input name their action.yml documents -- a JSON object
# mapping registry host to username/password/token entries
# the action writes into its docker client config to pull
# private images), one input name over from the
# already-gated `registry-password:` on the same actions,
# and its underscore twin `registry_credentials:` is the
# separator shape one away from the same hand-off. So
# `registry-credentials: ${{ inputs.registry-credentials }}`
# passed this audit with zero errors while the runner
# received caller-supplied registry authentication unscreened
# -- credentials that outlive the run for any private-registry
# pull the scanner performs on the shared self-hosted pool.
# Both now hold to the same presence ban; keys stay matched
# case-insensitively and the shared function already covers
# job-level reusable-call with: and composite steps. The
# separator twins are the same hole one spelling over again, and
# they were only ever added one at a time (registry_credentials,
# github_token, credentials_json, workload_identity_provider,
# service_account, access_token_scopes, access_token_subject,
# id_token_audience): the runner resolves `with:` names to
# INPUT_* / action-input lookups regardless of hyphen vs underscore
# (the already-gated package_json_file/package-json-file and
# cache_local_path/cache-local-path twins prove the two spellings
# reach the same hand-off), so every remaining twin passed this
# audit with zero errors while the runner received the same
# caller-supplied credential material unscreened --
# `ssh_private_key: ${{ inputs.ssh-private-key }}` on an SSH agent,
# `service-account: ${{ inputs.service-account }}` or
# `credentials-json: ${{ inputs.credentials-json }}` on
# google-github-actions/auth, `role_to_assume:` on
# configure-aws-credentials, `app_private_key:` and
# `registry_password:` and `branch_token:` and their hyphen twins
# one input name over from the gated spellings. The gate
# therefore derives each twin mechanically from the listed
# spellings (hyphen->underscore and underscore->hyphen) instead
# of lagging one twin per change, so every separator variant of a
# credential key is held to the same presence ban; keys stay
# matched case-insensitively and the shared function already
# covers job-level reusable-call with: and composite steps.
# Matches stay exact after downcasing, never substring or prefix
# matches, so longer non-credential names (`token-count:`,
# `service-account-name:`, `gpg-private-key-name:`) stay
# legitimate. Static non-credential with: wiring stays legitimate
# -- a bare `username:`
# or `server-username:` (no secret
# beside it), setup-java's `gpg-private-key-name:` (the keyring entry
# name, not material), configure-aws-credentials' `aws-region:` (a
# residency label, not a principal), its `role-duration-seconds:`/
# `mask-aws-account-id:` (session shape, not privilege),
# google-github-actions/auth's `token_format:`/`access_token_lifetime:`/
# `id_token_include_email:` (token shape: output format, duration and
# claim inclusion, not scope or principal), azure/login's
# `environment:`/`allow-no-subscriptions:`/`enable-AzPSSession:`/
# `mask-client-id:` (cloud/session/masking shape, not principal) and
# create-github-app-token's `owner:`/`skip-token-revoke:` (installation
# shaping, not principal selection) and docker/login-action's
# `logout:`/`ecr:` (session/cloud shape, not credential material),
# checkout's own `persist-credentials:` (a different key, matched
# exactly, not a substring) and cache `key:`/`restore-keys:` are not
# credential material. actions/checkout steps are exempt here only
# because their own dedicated block below already bans
# token:/ssh-key: with checkout-specific messages (and gains
# ssh-known-hosts:/github-server-url: in this same change).
CREDENTIAL_MATERIAL_WITH_KEYS_BASE = %w[
  token github-token ssh-key ssh-known-hosts password
  credentials access-token api-key client-secret
  aws-access-key-id aws-secret-access-key aws-session-token
  ssh-private-key private-key secrets secret-envs ssh
  credentials_json creds gpg-private-key gpg-passphrase server-password
  role-to-assume audience workload_identity_provider service_account
  inline-session-policy managed-policy-arns
  tenant-id client-id subscription-id app-id
  managed-session-policies delegates access_token_scopes
  access_token_subject id_token_audience auth-type
  repositories enterprise registry-auth scope
  github-pat token-setup-trivy registry-password
  app-private-key github_token branch-token
  registry-credentials registry_credentials
  mirror-token
  repo_token
  mvn-server-credentials mvn-server-repository-origins
  external-repository-token
  installation-id
  gist-secret
  role-external-id
  git-token
].freeze
# The create-pull-request git token is the same credential hole one
# input name over again, on the same peter-evans action as the
# already-gated `branch-token:`: peter-evans/create-pull-request
# spells the PAT the action uses for git operations `git-token:`
# (documented as "The Personal Access Token (PAT) that the action
# will use for git operations. Defaults to the value of `token`"),
# so `git-token: ${{ inputs.git-token }}` passed this audit with
# zero errors while the runner received caller-supplied credential
# material unscreened -- a personal access token with far wider
# scope than the job's own github.token, used by the action to push
# the pull-request branch. It now holds to the same presence ban;
# keys stay matched case-insensitively, the underscore twin
# (git_token) derives mechanically, and the shared function already
# covers job-level reusable-call with: and composite steps.
# The mirror-token input is the same credential hole one input name
# over again, on the same two setup actions as the already-gated
# `mirror:` above: actions/setup-node and actions/setup-python spell
# the mirror authentication blob `mirror-token:` (documented as
# "The token used as Authorization header when fetching from the
# mirror" / "Sent verbatim as the Authorization header" to the mirror
# host), one input name over from the already-gated `token:`, so
# `mirror-token: ${{ inputs.mirror-token }}` passed this audit with
# zero errors while the runner received caller-supplied mirror
# authentication unscreened -- a bearer credential destined for the
# caller-chosen mirror host itself, attached to the toolchain
# download the `mirror:` selection above now guards. It now holds to
# the same presence ban; keys stay matched case-insensitively, the
# underscore twin (mirror_token) derives mechanically, and the
# shared function already covers job-level reusable-call with: and
# composite steps.
# The Scorecard repository token is the same scanner-token
# hole one action over from the already-gated trivy
# `github-pat:`/`token-setup-trivy:` pair: ossf/scorecard-
# action spells its GitHub API token `repo_token:` (the exact
# input name its action.yml documents -- "Token to use for
# authentication", defaulting to github.token), so
# `repo_token: ${{ inputs.repo-token }}` passed this audit
# with zero errors while the runner received caller-supplied
# token material unscreened -- a personal access token with
# far wider scope than the job's own github.token, used by
# the scanner to query the repository it scores. It now
# holds to the same presence ban; keys stay matched
# case-insensitively, the hyphen twin (repo-token) derives
# mechanically, and the shared function already covers
# job-level reusable-call with: and composite steps.
# The setup-java Maven credential spellings are the same
# credential hole one input name over from already-gated
# neighbours, on the toolchain setup action already gated
# for jdk-file:/java-version-file:/mvn-repositories: above:
# actions/setup-java's `mvn-server-credentials:` is the
# multiline server credential list (`server-id:USERNAME_ENV:
# PASSWORD_ENV`) the action writes into its generated
# ~/.m2/settings.xml for Maven server authentication -- the
# exact analogue of anchore's already-gated
# `registry-credentials:` (registry host to
# username/password/token entries) and of build-push's
# already-gated `secret-envs:` (env-value names bound to
# their credential role) -- so
# `mvn-server-credentials: ${{ inputs.mvn-credentials }}`
# delivered caller-supplied credential bindings with zero
# errors while the action wrote them into settings.xml on the
# runner. Its companion `mvn-server-repository-origins:` is
# the credential-origin selection (multiline
# `server-id:repository-origin` list deciding which
# repository origins the configured credentials are released
# to), the credential-scope-selection analogue of docker/
# login's already-gated `scope:` and of create-github-app-
# token's gated `repositories:` (which resources a minted
# credential is released to) -- so
# `mvn-server-repository-origins: ${{ inputs.origins }}`
# redirected credential release to caller-named origins with
# zero errors. Both now hold to the same presence ban; keys
# stay matched case-insensitively, the hyphen/underscore
# twins (mvn_server_credentials,
# mvn_server_repository_origins) derive mechanically, and the
# shared function already covers job-level reusable-call
# with: and composite steps. Non-credential setup-java wiring
# (java-version, distribution, architecture, check-latest,
# force-download, set-default, server-id, the *-env-var name
# inputs which only NAME a job env var, cache/cache-jdk, the
# *-central shape toggles, and job-status) stays legitimate;
# setup-java's single-server `server-password:` name, which is
# likewise an env-var-name alias on that action, is already in
# the base list above as a material key (conservative) and is
# not repeated here.
# The CodeQL external-repository token is the same scanner-token
# hole one action over from the already-gated trivy
# `github-pat:`/`token-setup-trivy:` pair and the Scorecard
# `repo_token:`: github/codeql-action/init spells its token for
# fetching external config files and queries from a private
# repository `external-repository-token:` (the exact input name
# its action.yml documents -- "A token for fetching external
# config files and queries if they reside in a private
# repository"), so
# `external-repository-token: ${{ inputs.repo-token }}`
# delivered caller-supplied token material with zero errors
# while the runner received it unscreened. It now holds to the
# same presence ban; keys stay matched case-insensitively, the
# hyphen/underscore twin (external_repository_token) derives
# mechanically, and the shared function already covers
# job-level reusable-call with: and composite steps.
# The app-installation selection is the same principal-selection
# hole one input name over from the already-gated `app-id:` on the
# same action: actions/create-github-app-token spells the
# installation whose token the action mints `installation-id:` (the
# exact input name its action.yml documents), so
# `installation-id: ${{ inputs.installation }}`
# delivered caller-selected principal material with zero errors
# while the action minted and wrote an installation token for a
# caller-chosen installation to the shared runner before any
# validating run: script could screen the selection. It now holds
# to the same presence ban; keys stay matched case-insensitively,
# the underscore twin (installation_id) derives mechanically, and
# the shared function already covers job-level reusable-call
# with: and composite steps.
# The CodeQL gist-auth token is the same scanner-token hole one
# action over from the already-gated trivy
# `github-pat:`/`token-setup-trivy:` pair and the Scorecard
# `repo_token:`: github/codeql-action/analyze spells its token
# for uploading the SARIF report to a gist `gist-secret:` (the
# exact input name its action.yml documents), so
# `gist-secret: ${{ inputs.gist-secret }}`
# delivered caller-supplied token material with zero errors
# while the runner received it unscreened -- a personal access
# token with far wider scope than the job's own github.token,
# used by the scanner to publish the report to the caller-named
# gist. It now holds to the same presence ban; keys stay matched
# case-insensitively, the underscore twin (gist_secret) derives
# mechanically, and the shared function already covers job-level
# reusable-call with: and composite steps.
# The AWS assume-role external ID is the same credential hole one
# input name over from the already-gated `role-to-assume:`/
# `audience:` pair on the same action: aws-actions/configure-aws-
# credentials spells the external-ID token the role trusts before
# assuming it `role-external-id:` (the exact input name its
# action.yml documents -- "Optional token to be presented to the
# role"), so
# `role-external-id: ${{ inputs.external-id }}`
# delivered caller-supplied token material with zero errors
# while the runner received it unscreened -- a shared secret
# bound to the assumed role, written into the action's
# credential hand-off before any validating run: script can
# screen it. It now holds to the same presence ban; keys stay
# matched case-insensitively, the underscore twin
# (role_external_id) derives mechanically, and the shared
# function already covers job-level reusable-call with: and
# composite steps. (The lifecycle/cloud/architecture selections
# above -- `skip-token-revoke:`, `logout:`, `environment:`,
# `token-format:`/`token_format:` and `architecture:` -- are
# time/cloud/binary shaping, not material, so they stay out of
# this presence ban and hold only to the sanctioned set there.)
# Separator twins (see above): every hyphen/underscore variant of a
# credential key below resolves to the same INPUT_* hand-off, so the
# twins are included mechanically rather than enumerated one at a time.
CREDENTIAL_MATERIAL_WITH_KEYS = (
  CREDENTIAL_MATERIAL_WITH_KEYS_BASE +
  CREDENTIAL_MATERIAL_WITH_KEYS_BASE.flat_map { |k| [k.gsub("-", "_"), k.gsub("_", "-")] }.uniq
).freeze

# create-github-app-token's `permission-*` input family (see above):
# every input whose name starts with this prefix selects a token
# permission level, so the prefix itself -- not any one spelling -- is
# the credential-material key. The underscore twin `permission_`
# resolves to the same INPUT_* hand-off, so it is held too.
CREDENTIAL_PERMISSION_PREFIXES = %w[permission- permission_].freeze

def credential_with_errors(label, step, context)
  with_node = step.is_a?(Hash) ? step["with"] : nil
  return [] unless with_node.is_a?(Hash)

  with_node.filter_map do |key, _value|
    canonical = key.to_s.downcase
    next unless CREDENTIAL_MATERIAL_WITH_KEYS.include?(canonical) || CREDENTIAL_PERMISSION_PREFIXES.any? { |prefix| canonical.start_with?(prefix) }

    "#{label}: #{context} must not specify credential-material with: #{canonical}: (caller-supplied credential material is written to the shared runner by the action before any validating run script can screen it, the same credential hole the checkout token/ssh-key ban closed -- on this action)"
  end
end

# The persist-credentials gate below reads the checkout input by exact
# lowercase key (`dig("with", "persist-credentials") == false`), but action
# input names resolve case-insensitively -- the runner maps every with: key
# to the same uppercased INPUT_* variable regardless of spelling, exactly
# like the destination/credential keys above, which are therefore matched
# downcased. A checkout step spelling
# `with: {persist-credentials: false, Persist-Credentials: true}` (or the
# all-caps / interpolated twins) parses as two distinct Psych keys, so the
# exact dig reads the benign false, the case-sensitive duplicate-key scan
# sees no duplicate, the structural case-variant gate never inspects with:
# keys, and the audit passed it with zero errors while the platform, which
# resolves the case-variant duplicate to the same input, could persist
# credentials into the shared self-hosted runner git config -- the exact
# credential-persistence loss the persist-credentials gate exists to close,
# through a case-variant duplicate the exact dig cannot see. Every
# persist-credentials key in any case must therefore hold boolean false;
# a case-variant duplicate set to false beside the canonical false is
# unambiguous (every resolution agrees) and stays legitimate.
def persist_credentials_case_variant_errors(label, step, context)
  with_node = step.is_a?(Hash) ? step["with"] : nil
  return [] unless with_node.is_a?(Hash)

  with_node.filter_map do |key, value|
    next unless key.to_s.downcase.tr("_", "-") == "persist-credentials"
    next if value == false

    "#{label}: #{context} actions/checkout with: persist-credentials must be false (case-variant persist-credentials key #{key.inspect} set to #{value.inspect} bypasses the exact-key dig check -- action inputs resolve case-insensitively, so a capitalised duplicate persists credentials on the shared runner even beside an explicit lowercase false)"
  end
end

# actions/github-script executes its `script:` input as JavaScript with the
# full toolkit context (GitHub API client, token) -- a code-bearing input,
# unlike every other with: input above, which is data the action interprets.
# ${{ }} interpolation in `script:` is therefore not data wiring but
# caller-selected code: the runner expands the expression into the source
# text before the action process starts, with no chance for a validating
# run: script to screen it, so `script: ${{ inputs.script }}`,
# `script: "await github.rest...title: '${{ inputs.title }}'"` (partial
# interpolation inside otherwise static JS) or
# `script: ${{ format(...) }}` delivers caller/matrix/event-controlled
# JavaScript to the shared self-hosted runner and executes it -- the same
# pre-action hole already banned for step env on uses: steps and for
# destination/credential with: inputs, except the payload here is code, not
# a path or a token. The whole-key interpolation, partial-interpolation,
# format-wrapped and multiline block-scalar shapes all reach the same
# executed source, so any ${{ }} inside the value is banned; only a fully
# static script (authored in the template, executed verbatim) stays
# legitimate. Keys are matched case-insensitively (action input names are
# case-insensitive, exactly like the destination/credential keys above,
# and GitHub resolves owner/repo case-insensitively too, so
# Actions/GitHub-Script@<sha> is detected as well); a case-variant `With:`
# step key needs no separate rule because the structural case-variant gate
# already rejects it. Bare expressions without ${{ }} delimiters are not
# evaluated in with: values (unlike if:), so a substring check on the
# parsed value is sound here. At job level the same key is code-bearing
# wherever it lands -- a reusable-call with: script: input forwards
# caller-selected code to the callee (whose own audit may live in another
# repo), so it is held to the same ban one level up, mirroring the
# job-level destination gate. Non-github-script script:-named inputs are
# out of scope: no other pinned action executes its input as code.
def script_code_input_errors(label, with_node, context)
  return [] unless with_node.is_a?(Hash)

  with_node.filter_map do |key, value|
    next unless key.to_s.downcase == "script"
    next unless collect_strings(value).any? { |s| s.include?("${{") }

    "#{label}: #{context} with: script must not interpolate unvalidated ${{ }} expressions (caller expression expands into JavaScript executed by actions/github-script before any validating run script can screen it)"
  end
end

# `timeout-minutes:` is evaluated by the runner before a job/step starts
# (and holds the runner slot for its whole lifetime), exactly like the
# shell:/working-directory:/runs-on: fields already gated above -- yet it
# had no gate at all, so a template spelling `timeout-minutes: 35790`
# (GitHub's ~25-day maximum), `timeout-minutes: ${{ inputs.timeout }}`,
# `${{ matrix.timeout }}` or an arithmetic expression on the sanctioned
# input (`${{ inputs.timeout-minutes * 1000 }}`) passed this audit with
# zero errors while a hung step then occupied a shared self-hosted runner
# slot indefinitely, starving the pool every shared reusable draws from.
# The field is therefore held to the same shape as the other pre-execution
# selections: a static integer within the estate's existing 1..60 bound
# (the per-workflow contracts already pin every shared timeout default to
# 1..60), or the one sanctioned expression wiring every shared reusable
# uses -- `${{ inputs.timeout-minutes }}`, whose input default those
# contracts pin. Value identity, not a substring check, is used because
# GitHub coerces quoted numbers and evaluates bare/arithmetic expressions;
# strings ("15"), floats, zero/negative and >60 values are all rejected.
SANCTIONED_TIMEOUT_EXPR = "${{ inputs.timeout-minutes }}".freeze
MAX_TIMEOUT_MINUTES = 60

def timeout_minutes_errors(label, node, context)
  return [] unless node.is_a?(Hash) && node.key?("timeout-minutes")

  value = node["timeout-minutes"]
  return [] if value.is_a?(Integer) && value >= 1 && value <= MAX_TIMEOUT_MINUTES
  return [] if value == SANCTIONED_TIMEOUT_EXPR

  ["#{label}: #{context} timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression, got #{value.inspect} (unbounded or expression-selected timeouts occupy a shared self-hosted runner indefinitely, before any validating run script can screen it)"]
end

# `strategy:` (and its `matrix:`) is evaluated by the runner before any
# job starts: it decides how many jobs fan out and with what `matrix.*`
# context every later expression in the job evaluates. A
# caller/matrix-selected matrix (`matrix: ${{ fromJSON(inputs.matrix) }}`,
# `matrix: ${{ inputs.matrix }}`, a dimension value such as
# `os: ["${{ inputs.os }}"]`, an include entry interpolating an
# expression, or expression-selected fail-fast/max-parallel) therefore
# chooses the job fan-out and every matrix-fed value unscreened -- the
# same pre-execution selection hole already banned for
# shell:/working-directory:/environment:, one field over. It is the
# matrix-expression-indirection hole: this audit previously never
# inspected job["strategy"] at all (the key appeared only in the
# case-variant list), so every one of those shapes passed with zero
# errors while the runner expanded caller-supplied JSON into up to 256
# unscreened job legs on the shared self-hosted pool. Static matrices
# stay legitimate (literal dimension lists; literal hosted-runner
# strings inside them are still caught by the hosted-runner scan
# above). Only ${{ }} interpolation anywhere under strategy: is banned,
# and strategy:/strategy.matrix must be mappings (matching the
# job-concurrency string-form ban): a string strategy/matrix is exactly
# the whole-matrix expression shape, and a non-expression string matrix
# is malformed GitHub Actions that fails closed here. Subkeys are
# case-checked so `Matrix:`/`Fail-Fast:` cannot evade the scan while
# GitHub honors them case-insensitively; matrix dimension names
# themselves are user keys and keep their casing, like env var names.
STRATEGY_STRUCTURAL_KEYS = %w[matrix include exclude fail-fast max-parallel].freeze

# `concurrency:` subkeys (`group:`/`cancel-in-progress:`) are structural
# too, but were outside the case-variant check above -- exactly the gap
# the strategy subkey check closes one field over. The SHA-keyed main
# gate below reads them case-sensitively (`conc["group"]`,
# `conc["cancel-in-progress"]`), so a template spelling
# `concurrency: {group: <SHA-keyed>, cancel-in-progress: <main-safe>,
# Group: ci-${{ github.ref }}, Cancel-In-Progress: true}` passed with
# zero errors while the platform, which resolves structural keys
# case-insensitively, could honor the case-variant duplicate: a ref-keyed
# group with main-cancelling true -- the exact main-run eviction the
# SHA-keyed gate exists to close, through a case-variant duplicate the
# case-sensitive duplicate-key scan cannot see either (`group`/`Group`
# are distinct scalar keys). Case-variant subkeys are therefore rejected
# outright at both workflow and job level, mirroring strategy:. A
# case-variant-only spelling already failed closed (the canonical
# lookups read nil and the SHA-keyed check fired); only the duplicate
# shape was green.
CONCURRENCY_STRUCTURAL_KEYS = %w[group cancel-in-progress].freeze

def strategy_errors(label, job, context)
  return [] unless job.is_a?(Hash) && job.key?("strategy")

  strategy = job["strategy"]
  errors = case_variant_errors(label, strategy, STRATEGY_STRUCTURAL_KEYS, "#{context} strategy")
  unless strategy.is_a?(Hash)
    return errors + ["#{label}: #{context} strategy must be a mapping (expression-selected matrix fans out unscreened jobs before any validating run script can screen it)"]
  end
  if strategy.key?("matrix") && !strategy["matrix"].is_a?(Hash)
    errors << "#{label}: #{context} strategy.matrix must be a mapping (expression-selected matrix fans out unscreened jobs before any validating run script can screen it)"
  end
  if collect_strings(strategy).any? { |s| s.include?("${{") }
    errors << "#{label}: #{context} strategy must not interpolate unvalidated ${{ }} expressions (expression-selected matrix fans out unscreened jobs and feeds every matrix.* context)"
  end
  errors
end

def collect_strings(node, out = [])
  case node
  when String
    out << node
  when Array
    node.each { |el| collect_strings(el, out) }
  when Hash
    node.each do |k, v|
      collect_strings(k, out)
      collect_strings(v, out)
    end
  end
  out
end

# YAML 1.1 boolean synonyms are a parser-divergence hole in every boolean
# gate below held to explicit `== false`: persist-credentials (checkout
# credential persistence), continue-on-error (failure masking, at job,
# step and composite-step level alike) and allow-unsafe-pr-checkout (the
# checkout pwn-request toggle, workflow and composite alike). Ruby's Psych
# parses `no`/`No`/`NO` and `off`/`Off`/`OFF` as boolean false, so
# `persist-credentials: off` satisfies
# `dig("with", "persist-credentials") == false`, `continue-on-error: off`
# satisfies `continue-on-error == false` and
# `allow-unsafe-pr-checkout: off` satisfies the checkout must-be-false
# check -- all three pass the parsed audit alone. The GitHub platform
# does not use YAML 1.1 booleans (the `on:` trigger key -- parsed as
# boolean true by Psych, as the string "on" by the platform -- proves the
# two parsers differ), so it hands the consumer the string "off"/"no",
# which is not "false": checkout does not accept it as disabling
# credential persistence or as keeping fork code out of the trusted
# context, and the runner does not accept it as disabling failure
# masking -- a failing verification job/step can report success. The
# parsed gate can therefore no longer prove its own property for these
# spellings. They are banished at the raw-text level alongside the
# tab-indentation check. True-side synonyms (`yes`/`on`) need no raw
# rule: Psych reads them as true and the parsed gate already rejects
# them. Single-letter `n`/`y` are not booleans in Psych and are rejected
# as strings by the parsed gate, so they are out of scope here.
# Case-variant spellings of the canonical word itself (`False`, `FALSE`,
# `fAlSe`) are the same hole one spelling over: Psych also resolves them
# to boolean false, so they satisfy every parsed gate, while the platform
# hands the consumer the string "False"/"FALSE", which is not "false".
# The raw scan therefore flags every unquoted false-spelling except the
# exact canonical `false`, for every gated key. Separator twins of a
# gated key (`persist_credentials:`, `allow_unsafe_pr_checkout:`,
# `continue_on_error:`) are held to the same rule: the parsed gates
# normalise the twins to the canonical key they hold to false, so a twin
# spelling the synonym passes them too, and the scan matches keys after
# the same downcase + separator normalisation (a twin can only be a
# spelling of the gated key, so the blunt anywhere-in-document match
# this scan already uses gains no false positive from it). Quoted
# *values* (`"off"`, `"False"`) parse as strings and are already
# rejected by the parsed gates, so they are not matched either.
#
# The raw scan is AST-based, not a text regex: a regex over the bytes misses
# the same synonym spelled as a quoted key (`"persist-credentials": off`),
# an anchored value (`persist-credentials: &cred off`) or a tagged value
# (`persist-credentials: !!bool off`), all of which Psych still parses to
# boolean false. Walking Psych's node tree finds any gated key in any
# quoting/flow style and flags its value when the value scalar is unquoted
# and spells no/off in any case, or spells false in any non-canonical case.
# The old text regexes survive only as a fallback for raw text Psych cannot
# parse at all (the parsed gate's safe_load rejects such files first, so
# this is defence in depth).
PERSIST_CREDENTIALS_YAML11_FALSE_RE = /persist-credentials\s*:\s*(?:no|off)\b/i.freeze
CONTINUE_ON_ERROR_YAML11_FALSE_RE = /continue-on-error\s*:\s*(?:no|off)\b/i.freeze
ALLOW_UNSAFE_PR_CHECKOUT_YAML11_FALSE_RE = /allow-unsafe-pr-checkout\s*:\s*(?:no|off)\b/i.freeze
BOOLEAN_FALSE_GATE_KEYS = %w[persist-credentials continue-on-error allow-unsafe-pr-checkout].freeze

def yaml11_false_synonym_scalar?(node)
  return false unless node.is_a?(Psych::Nodes::Scalar) && !node.quoted

  value = node.value.to_s
  %w[no off false].include?(value.downcase) && value != "false"
end

# Returns the gated key (canonical lowercase) whose value is spelled with a
# non-canonical YAML 1.1 false synonym, or nil when no mapping in the tree
# carries such a spelling. The walk covers every mapping in the document,
# so job, step and composite-step spellings of any gated key are all found.
# Keys are matched after downcasing and separator normalisation (the same
# normalisation the parsed gates apply to with: keys), so a separator twin
# spelling the synonym is flagged under its canonical name too.
def yaml11_false_synonym_key_in_node(node)
  case node
  when Psych::Nodes::Mapping
    node.children.each_slice(2) do |key, value|
      canonical = key.is_a?(Psych::Nodes::Scalar) ? key.value.to_s.downcase.tr("_", "-") : nil
      if canonical && BOOLEAN_FALSE_GATE_KEYS.include?(canonical) && yaml11_false_synonym_scalar?(value)
        return canonical
      end

      found = yaml11_false_synonym_key_in_node(key) || yaml11_false_synonym_key_in_node(value)
      return found if found
    end
    nil
  when Psych::Nodes::Sequence, Psych::Nodes::Document
    node.children.each do |child|
      found = yaml11_false_synonym_key_in_node(child)
      return found if found
    end
    nil
  else
    nil
  end
end

def yaml_boolean_synonym_errors(label, raw)
  flagged_key = begin
    yaml11_false_synonym_key_in_node(Psych.parse(raw.to_s))
  rescue Psych::SyntaxError
    if raw.to_s.match?(PERSIST_CREDENTIALS_YAML11_FALSE_RE)
      "persist-credentials"
    elsif raw.to_s.match?(CONTINUE_ON_ERROR_YAML11_FALSE_RE)
      "continue-on-error"
    elsif raw.to_s.match?(ALLOW_UNSAFE_PR_CHECKOUT_YAML11_FALSE_RE)
      "allow-unsafe-pr-checkout"
    end
  end
  return [] unless flagged_key

  ["#{label}: #{flagged_key} must be the canonical false (YAML 1.1 no/off are parsed as false by this audit but handed to the platform as strings, evading the boolean gate for #{flagged_key})"]
end

# Duplicate mapping keys are the same parser-ambiguity class one shape
# over. Psych resolves duplicates last-wins, so a template spelling
# `uses: evil/action@v1` followed by `uses: actions/checkout@<sha>` (or
# `run: echo ${{ inputs.cmd }}` followed by a clean `run:`, a
# `permissions: {contents: write}` before a read one, a main-cancelling
# `concurrency:` before a SHA-keyed one) parses as the benign value and
# passes every parsed gate below -- while any consumer that resolves
# duplicates first-wins executes the evil value. The parsed audit alone
# cannot prove which value the platform executes, so duplicate keys in
# any mapping are rejected outright at the raw AST level, alongside the
# tab and YAML 1.1 synonym bans. Keys are compared by scalar value, so a
# quoted duplicate (`"uses":` before `uses:`) is caught too; YAML 1.1
# boolean spellings normalize to one token so the `on:`/`true:` aliasing
# this audit already recognizes (see workflow_on) cannot be duplicated
# either. Non-scalar keys cannot be structural workflow keys and are
# skipped; unparseable input is rejected by safe_load before this scan
# runs on real files, so a syntax error here returns no flags.
YAML11_TRUE_KEY_RE = /\A(?:yes|true|on)\z/i.freeze
YAML11_FALSE_KEY_RE = /\A(?:no|false|off)\z/i.freeze

def duplicate_key_normalized(key)
  return nil unless key.is_a?(Psych::Nodes::Scalar)

  value = key.value.to_s
  return "bool:true" if value.match?(YAML11_TRUE_KEY_RE)
  return "bool:false" if value.match?(YAML11_FALSE_KEY_RE)

  value
end

def duplicate_keys_in_node?(node)
  case node
  when Psych::Nodes::Mapping
    seen = {}
    node.children.each_slice(2) do |key, value|
      normalized = duplicate_key_normalized(key)
      return true if normalized && seen[normalized]

      seen[normalized] = true if normalized
      return true if duplicate_keys_in_node?(key) || duplicate_keys_in_node?(value)
    end
    false
  when Psych::Nodes::Sequence, Psych::Nodes::Document
    node.children.any? { |child| duplicate_keys_in_node?(child) }
  else
    false
  end
end

def duplicate_key_errors(label, raw)
  flagged = begin
    duplicate_keys_in_node?(Psych.parse(raw.to_s))
  rescue Psych::SyntaxError
    false
  end
  return [] unless flagged

  ["#{label}: duplicate mapping keys are forbidden (duplicate keys resolve differently across YAML parsers -- this audit's Psych keeps the last value -- so the surviving value cannot be proven to be the one the platform executes)"]
end

# Merge keys (`<<:`) and alias references (`*name`) are the same
# parser-ambiguity class one shape over. Psych resolves an inline merge
# mapping explicit-wins, so a step spelling
# `<<: {uses: evil/action@v1}` followed by `uses: actions/checkout@<sha>`
# (or a merged env interpolating `${{ }}` beside a static explicit env, a
# merged persist-credentials: true beside an explicit false, a merged
# concurrency group cancelling main beside a SHA-keyed explicit one) parses
# as the benign value and passes every parsed gate below -- while any
# consumer that resolves merges merged-wins executes the evil value. Alias
# references are rejected by this harness's own `YAML.safe_load(...,
# aliases: false)` loader outright (an unhandled exception, not a contract
# failure), and the parsed audit alone cannot prove either construct's
# surviving value is the one the platform executes, so both are rejected at
# the raw AST level alongside the duplicate-key ban. A `<<` key is flagged
# regardless of quoting (Psych merges a quoted `"<<"` too); anchor-only
# scalars (`uses: &u <sha>`, no reference) carry no key-selection ambiguity
# and stay legitimate, as do shell heredocs (`<<'PY'`) inside run: block
# scalars, which parse as plain scalar content, never as keys. Unparseable
# input is rejected by safe_load before this scan runs on real files, so a
# syntax error here returns no flags.
def merge_or_alias_in_node?(node)
  case node
  when Psych::Nodes::Alias
    true
  when Psych::Nodes::Mapping
    node.children.each_slice(2) do |key, value|
      return true if key.is_a?(Psych::Nodes::Scalar) && key.value.to_s == "<<"
      return true if merge_or_alias_in_node?(key) || merge_or_alias_in_node?(value)
    end
    false
  when Psych::Nodes::Sequence, Psych::Nodes::Document
    node.children.any? { |child| merge_or_alias_in_node?(child) }
  else
    false
  end
end

def yaml_merge_alias_errors(label, raw)
  flagged = begin
    merge_or_alias_in_node?(Psych.parse(raw.to_s))
  rescue Psych::SyntaxError
    false
  end
  return [] unless flagged

  ["#{label}: YAML merge keys (<<) and aliases (*name) are forbidden (merge keys and aliases resolve differently across YAML parsers -- this audit's Psych merges inline <<: mappings explicit-wins and the harness loader rejects aliases outright -- so the surviving value cannot be proven to be the one the platform executes, the same parser-ambiguity class as duplicate keys)"]
end

# Job/workflow outputs are the same credential channel one shape over
# from the reusable-call secrets: mapping gated above, through a field
# this audit never inspected at all. A job spelling
# `outputs: {token: "${{ secrets.TOKEN }}"}` (or a partial
# `prefix-${{ secrets.TOKEN }}`, a format()-wrapped
# `${{ format('{0}', secrets.TOKEN) }}`, a case-variant
# `${{ Secrets.TOKEN }}`, a bracket `${{ secrets['TOKEN'] }}` or the
# job's own `${{ github.token }}`) publishes a masked secret into a
# plaintext output: every dependent job reads it via
# `needs.<job>.outputs.token` -- including jobs that never declared
# the environment holding that secret -- and a reusable workflow
# re-publishes it to its caller through
# `on.workflow_call.outputs.<name>.value`, all before any validating
# run: script can screen it and outside the masking the secrets:
# channel preserves. Values are scanned as whole strings (collect_
# strings), so partial and wrapped shapes reach the same published
# output; the match is case-insensitive because the expression
# contexts resolve case-insensitively. Static outputs and step-output
# forwarding (`${{ steps.build.outputs.version }}`, partial
# compositions of it, `${{ github.sha }}`) stay legitimate: they
# publish run data, never credential material. The same rule holds
# for defined outputs (`on.workflow_call.outputs` and composite
# `outputs:`, whose values live under each definition's `value:` key)
# via defined_outputs_secret_reference_errors.
SECRET_CONTEXT_REFERENCE_RE = /(?:\bsecrets\b|\bgithub\s*(?:\.\s*token\b|\[\s*['"]?token['"]?\s*\]))/i.freeze

def outputs_secret_reference_errors(label, outputs_node, context)
  return [] unless outputs_node.is_a?(Hash)

  outputs_node.filter_map do |output_name, output_value|
    next unless collect_strings(output_value).any? { |s| s.match?(SECRET_CONTEXT_REFERENCE_RE) }

    "#{label}: #{context} outputs #{output_name.inspect} must not reference secrets context (publishing a masked secret or github.token into a plaintext output exposes it to every dependent job and to the workflow caller, bypassing masking and the secrets: channel)"
  end
end

# Defined-output definitions (`on.workflow_call.outputs.<name>` and
# composite `outputs.<name>`) carry their published value under the
# structural `value:` key, and the `on.workflow_call` mapping itself
# carries `inputs:`/`secrets:`/`outputs:` structurally -- yet neither
# level was in any case-variant list, and the secrets scan above read
# both levels by exact lowercase key (`output_def["value"]`,
# `workflow_call["outputs"]`). A template spelling
# `outputs: {token: {Value: "${{ secrets.TOKEN }}"}}` (or
# `Outputs:` one level up, at workflow_call or composite level) therefore
# published a masked secret to the caller / calling job with zero
# errors while this audit saw no `value` at all -- the exact plaintext
# secrets channel the scan exists to close, through a case-variant
# structural key the exact-key read cannot see, the same class already
# closed for strategy/concurrency/defaults subkeys. The structural
# keys are therefore rejected in non-canonical case outright, and the
# scan below additionally reads `value:`/`outputs:` case-insensitively
# as defence in depth, so a case-variant secrets value is reported as
# the secrets leak it is, not merely as a casing slip. Output names
# themselves are user keys and keep their casing, like env var names.
WORKFLOW_CALL_STRUCTURAL_KEYS = %w[inputs secrets outputs].freeze
OUTPUT_DEFINITION_STRUCTURAL_KEYS = %w[value description].freeze

def outputs_node_case_insensitive(node)
  return nil unless node.is_a?(Hash)

  pair = node.find { |key, _value| key.to_s.downcase == "outputs" }
  pair ? pair[1] : nil
end

def defined_output_definition_case_variant_errors(label, outputs_node, context)
  return [] unless outputs_node.is_a?(Hash)

  outputs_node.flat_map do |output_name, output_def|
    case_variant_errors(label, output_def, OUTPUT_DEFINITION_STRUCTURAL_KEYS, "#{context} outputs #{output_name.inspect}")
  end
end

def defined_outputs_secret_reference_errors(label, outputs_node, context)
  return [] unless outputs_node.is_a?(Hash)

  outputs_node.filter_map do |output_name, output_def|
    next unless output_def.is_a?(Hash)

    value_pair = output_def.find { |key, _value| key.to_s.downcase == "value" }
    next unless value_pair
    next unless collect_strings(value_pair[1]).any? { |s| s.match?(SECRET_CONTEXT_REFERENCE_RE) }

    "#{label}: #{context} outputs #{output_name.inspect} must not reference secrets context (publishing a masked secret or github.token into a plaintext output exposes it to every dependent job and to the workflow caller, bypassing masking and the secrets: channel)"
  end
end

# Validates SHA-keyed main concurrency, least-privilege permissions, 40-hex SHA action pins,
# self-hosted runner labels, and zero inline ${{ }} in any `run:` block. Returns an array of violations.
def audit_workflow_or_template_doc(label, data, require_workflow_call: true)
  errors = []
  unless data.is_a?(Hash)
    return ["#{label}: workflow YAML did not parse as a mapping"]
  end

  errors.concat(case_variant_errors(label, data, WORKFLOW_STRUCTURAL_KEYS, "workflow"))
  errors.concat(defaults_case_variant_errors(label, data, "workflow"))
  errors.concat(shell_interpolation_errors(label, defaults_run_shell(data), "workflow defaults.run"))
  errors.concat(working_directory_interpolation_errors(label, defaults_run_working_directory(data), SANCTIONED_DEFAULTS_WORKING_DIRECTORY_EXPRS, "workflow defaults.run"))

  if require_workflow_call
    on_cfg = data["on"] || data[true]
    unless on_cfg.is_a?(Hash) && on_cfg.keys == ["workflow_call"]
      errors << "#{label}: must trigger exclusively on workflow_call"
    end
  end

  # Defined workflow outputs (on.workflow_call.outputs.<name>.value)
  # re-publish job outputs to the workflow caller, so they are the
  # same plaintext secrets channel as job outputs below, one level up:
  # a value referencing secrets context publishes a masked secret to
  # the caller with no masking and no validating run script in scope.
  workflow_call_cfg = (data["on"] || data[true])
  if workflow_call_cfg.is_a?(Hash) && workflow_call_cfg["workflow_call"].is_a?(Hash)
    workflow_call_node = workflow_call_cfg["workflow_call"]
    workflow_call_outputs = outputs_node_case_insensitive(workflow_call_node)
    errors.concat(case_variant_errors(label, workflow_call_node, WORKFLOW_CALL_STRUCTURAL_KEYS, "workflow_call"))
    errors.concat(defined_output_definition_case_variant_errors(label, workflow_call_outputs, "workflow_call"))
    errors.concat(defined_outputs_secret_reference_errors(label, workflow_call_outputs, "workflow_call"))
  end

  if data["permissions"] != { "contents" => "read" }
    errors << "#{label}: top-level permissions must be {contents: read}"
  end

  # Top-level env applies to every step, including actions/checkout and the
  # setup actions that run before any run: step, so it is held to the same
  # rule as job-level env below: no ${{ }} interpolation of caller input.
  # Previously top-level env passed the shared audit silently while the
  # identical job-level pattern was forbidden.
  top_env = data["env"]
  if top_env.is_a?(Hash) && top_env.values.any? { |v| v.to_s.include?("${{") }
    errors << "#{label}: top-level env must not interpolate unvalidated ${{ }} expressions before checkout/setup steps"
  end

  if collect_strings(data).any? { |s| s.match?(HOSTED_RUNNER_RE) }
    errors << "#{label}: must not reference GitHub-hosted runner labels"
  end

  conc = data["concurrency"]
  if !conc.is_a?(Hash)
    errors << "#{label}: missing top-level concurrency mapping"
  else
    errors.concat(case_variant_errors(label, conc, CONCURRENCY_STRUCTURAL_KEYS, "concurrency"))
    group = conc["group"].to_s
    cancel = conc["cancel-in-progress"]
    unless concurrency_group_sha_keyed?(group)
      errors << "#{label}: concurrency.group must key refs/heads/main on github.sha (#{MAIN_SHA_KEY_EXPR}), got #{group.inspect}"
    end
    unless cancel == MAIN_CANCEL_EXPR
      errors << "#{label}: concurrency.cancel-in-progress must be #{MAIN_CANCEL_EXPR.inspect}, got #{cancel.inspect}"
    end
  end

  jobs = data["jobs"]
  if !jobs.is_a?(Hash) || jobs.empty?
    errors << "#{label}: must define at least one job"
  else
    jobs.each do |job_id, job|
      errors.concat(case_variant_errors(label, job, JOB_STRUCTURAL_KEYS, "job #{job_id}"))
      errors.concat(defaults_case_variant_errors(label, job, "job #{job_id}"))
      errors.concat(shell_interpolation_errors(label, defaults_run_shell(job), "job #{job_id} defaults.run"))
      errors.concat(working_directory_interpolation_errors(label, defaults_run_working_directory(job), SANCTIONED_DEFAULTS_WORKING_DIRECTORY_EXPRS, "job #{job_id} defaults.run"))
      # runs-on selects the execution environment for every step in the job.
      # The hosted-runner ban in this audit only sees literal label strings, so an
      # expression-selected runner (`runs-on: ${{ matrix.os }}`,
      # `${{ inputs.runs-on }}`, or `${{ format('ubuntu-{0}', 'latest') }}`
      # whose fragments never spell a hosted label contiguously) routes the
      # job to a GitHub-hosted runner at runtime while this audit sees no
      # hosted string -- the same environment-selection bypass the literal
      # ban exists to close, through expression indirection. Literal label
      # strings/lists stay legitimate (hosted literals are still caught by
      # the collect_strings scan), and the single sanctioned expression
      # form used by every shared reusable workflow --
      # `${{ fromJSON(inputs.runs-on) }}`, whose input default the
      # per-workflow contracts pin to the self-hosted pool -- stays
      # legitimate. Every other ${{ }} in runs-on is forbidden.
      if job.key?("runs-on")
        runs_on_strings = collect_strings(job["runs-on"])
        sanctioned_runs_on_re = /\A\$\{\{\s*fromJSON\(inputs\.runs-on\)\s*\}\}\z/
        if runs_on_strings.any? { |s| s.include?("${{") && !s.strip.match?(sanctioned_runs_on_re) }
          errors << "#{label}: job #{job_id} runs-on must not interpolate unvalidated ${{ }} expressions except the sanctioned fromJSON(inputs.runs-on) form (expression-selected runners bypass the hosted-runner ban)"
        end
      end
      # `runs-on-group:` is the runner-group twin of `runs-on:` above,
      # one key over: it selects the runner group the job executes on
      # (for larger runners / self-hosted runner groups) instead of a
      # label list, and the runner resolves it before any validating
      # run: script can screen it. An expression-selected group
      # (`runs-on-group: ${{ inputs.group }}`, `${{ matrix.group }}`,
      # `${{ fromJSON(inputs.group) }}`) therefore routes the job to a
      # caller-chosen runner group while this audit sees no runner
      # selection at all -- the same environment-selection bypass the
      # runs-on gate closes, through a sibling key the gate never
      # inspected (and the hosted-runner scan cannot see group names,
      # which never spell a hosted label). No sanctioned expression
      # form is needed here: no shared reusable uses runs-on-group
      # (every shared reusable wires `runs-on:` to
      # fromJSON(inputs.runs-on) and its input default pins the
      # self-hosted pool), so every ${{ }} is unscreened. Static group
      # names stay legitimate (a template author pinning the group is
      # a deliberate placement gate, while a caller expression
      # choosing it is unscreened runner selection); case variants
      # are rejected by JOB_STRUCTURAL_KEYS above.
      if job.key?("runs-on-group")
        if collect_strings(job["runs-on-group"]).any? { |s| s.include?("${{") }
          errors << "#{label}: job #{job_id} runs-on-group must not interpolate unvalidated ${{ }} expressions (expression-selected runner groups bypass the hosted-runner ban, the runs-on-group twin of the runs-on gate)"
        end
      end
      if job["permissions"] != { "contents" => "read" }
        errors << "#{label}: job #{job_id} must declare permissions {contents: read}"
      end
      # Job-level concurrency overrides workflow-level concurrency in GitHub
      # Actions, so a job group like ci-${{ github.ref }} with
      # cancel-in-progress: true can cancel main runs even when the top-level
      # group is SHA-keyed. Hold any job-level mapping to the same SHA-keyed
      # main / non-cancelling rule; string form is forbidden (same as top-level).
      if job.key?("concurrency")
        job_conc = job["concurrency"]
        unless job_conc.is_a?(Hash)
          errors << "#{label}: job #{job_id} concurrency must be a mapping with SHA-keyed main group, got #{job_conc.inspect}"
        else
          errors.concat(case_variant_errors(label, job_conc, CONCURRENCY_STRUCTURAL_KEYS, "job #{job_id} concurrency"))
          job_group = job_conc["group"].to_s
          job_cancel = job_conc["cancel-in-progress"]
          unless concurrency_group_sha_keyed?(job_group)
            errors << "#{label}: job #{job_id} concurrency.group must key refs/heads/main on github.sha (#{MAIN_SHA_KEY_EXPR}), got #{job_group.inspect}"
          end
          unless job_cancel == MAIN_CANCEL_EXPR
            errors << "#{label}: job #{job_id} concurrency.cancel-in-progress must be #{MAIN_CANCEL_EXPR.inspect}, got #{job_cancel.inspect}"
          end
        end
      end
      # Job-level reusable-workflow calls (job.uses) execute remote code with
      # the caller's token, so they are held to the same 40-hex SHA pin as
      # step-level actions; local ./ calls run in-repo code and need no ref.
      # The local exemption is for a static in-repo path only: an
      # expression-selected local path (`./${{ inputs.wf }}` or
      # `./.github/workflows/${{ matrix.wf }}.yml`) passed this audit via the
      # bare start_with?("./") prefix check while the runner resolved the
      # interpolation to any workflow file in this repo -- e.g. the caller
      # selecting the release-boundary workflow instead of the CI job --
      # the same expression-selected execution hole banned for shell:/
      # needs:/runs-on: above, through the pin gate's own local exception.
      # A local uses carrying ${{ }} is therefore held to the 40-hex pin
      # like every other uses (and fails it, since the pin regex cannot
      # match interpolation); static local paths stay legitimate, as do
      # 40-hex pinned remote calls.
      # The job's `with:` inputs are likewise evaluated by the runner before
      # the called workflow's first run script can screen them, so they share
      # the step-level destination gate: a destination-shaped input (the
      # shared reusables all wire `working-directory` to
      # defaults.run.working-directory by design) selected by caller/matrix
      # expression reintroduces the same traversal/redirect hole one level
      # up, bypassing the destination gate that only inspects step `with:`.
      if job.key?("uses")
        job_uses = job["uses"].to_s
        local_uses = job_uses.start_with?(LOCAL_USES_PREFIX) && !job_uses.include?("${{")
        unless local_uses || job_uses.match?(PINNED_REUSABLE_RE)
          errors << "#{label}: job #{job_id} must pin uses to 40-hex SHA, got #{job_uses.inspect}"
        end
        errors.concat(action_with_destination_errors(label, job["with"], "job #{job_id}"))
        # Same credential-material hole one level up: a reusable-call
        # with: credential-material input (token:/github-token:/ssh-key:/
        # ssh-known-hosts:/password:/credentials:/access-token:/api-key:/
        # client-secret:/aws-access-key-id:/aws-secret-access-key:/
        # aws-session-token:/ssh-private-key:/private-key:/secrets:/
        # secret-envs:/ssh:/credentials_json:/creds:/gpg-private-key:/
        # gpg-passphrase:/server-password:/role-to-assume:/audience:/
        # workload_identity_provider:/service_account:/inline-session-
        # policy:/managed-policy-arns:/tenant-id:/client-id:/
        # subscription-id:/app-id:/managed-session-policies:/delegates:/
        # access_token_scopes:/access_token_subject:/id_token_audience:/
        # auth-type:/repositories:/enterprise:/registry-auth:/scope:/
        # github-pat:/token-setup-trivy:/registry-password:/
        # app-private-key:/github_token:/branch-token:/
        # registry-credentials:/registry_credentials:/mirror-token:/
        # repo_token:/repo-token:/mvn-server-credentials:/
        # mvn-server-repository-origins:/permission-* family)
        # input forwards caller-supplied credential material to the callee
        # (which declares it as an input and may write it to the runner --
        # .npmrc, git config, docker client config -- before any validating
        # run: script can screen it), bypassing the declared
        # on.workflow_call.secrets contract exactly like the banned
        # secrets: inherit above, but through the with: channel the
        # step-level credential gate never inspected. Presence, not
        # interpolation, is banned, matching the step-level gate: no shared
        # template needs to pass any credential to a callee this way (the
        # named secrets: mapping is the sanctioned channel). The job node
        # itself is passed as the `step` argument: like a step, it carries
        # the with: mapping under the same key.
        errors.concat(credential_with_errors(label, job, "job #{job_id}"))
        # Same code-bearing-input hole one level up: a reusable-call
        # with: script: input forwards caller-selected code to the callee.
        errors.concat(script_code_input_errors(label, job["with"], "job #{job_id}"))
      end
      job_env = job["env"]
      if job_env.is_a?(Hash) && job_env.values.any? { |v| v.to_s.include?("${{") }
        errors << "#{label}: job #{job_id} env must not interpolate unvalidated ${{ }} expressions before checkout/setup steps"
      end
      # Job-level container:/services: run an image entrypoint with the job's
      # token and no chance for a validating run: script to screen it. Image
      # refs carry no 40-hex SHA pin (mutable tags allowed), so a template
      # specifying container: {image: evil/image:latest} — or wiring the image
      # straight from caller input — passed this audit silently and executed
      # unpinned remote code exactly like an unpinned action. No real reusable
      # workflow uses either field (self-hosted macOS pool runs natively), so
      # both are forbidden outright, in any form.
      if job.key?("container")
        errors << "#{label}: job #{job_id} must not specify container: (unpinned image execution bypasses the SHA pin audit)"
      end
      if job.key?("services")
        errors << "#{label}: job #{job_id} must not specify services: (unpinned image execution bypasses the SHA pin audit)"
      end
      # Job-level `if:` selects whether the job runs at all. An
      # expression-selected skip (`if: ${{ inputs.skip }}`,
      # `if: ${{ matrix.d }}` or the bare `if: inputs.skip` form that
      # GitHub evaluates without ${{ }} delimiters) lets caller/matrix
      # context suppress a required verification job while this audit's
      # other gates still pass on the skipped job's static shape -- the
      # same false-green loss the concurrency cancel-main gate closes,
      # through execution gating rather than cancellation. No shared
      # reusable needs a job-level if (step-level if: for optional
      # cache/lint steps stays legitimate), so the key is forbidden
      # outright in any value form. Value presence, not a ${{
      # substring check, is used because GitHub also evaluates bare
      # `if:` expressions with no delimiters.
      if job.key?("if")
        errors << "#{label}: job #{job_id} must not specify if: (expression-selected job skipping suppresses required verification)"
      end
      # `continue-on-error:` selects failure semantics: a job/step
      # reporting success after failing makes a red verification signal
      # read green. Literal true, quoted/coerced truthy strings and
      # ${{ }} interpolation (`${{ inputs.mask }}`) all let caller/matrix
      # context mask failures the same way job if: skips them. The key
      # is held to explicit boolean false (absent is fine); every other
      # present value is forbidden. Value identity against boolean
      # false is used (not a substring check) because GitHub coerces
      # truthy strings for booleans and evaluates bare `if:`-style
      # spellings without delimiters.
      if job.key?("continue-on-error") && job["continue-on-error"] != false
        errors << "#{label}: job #{job_id} continue-on-error must be false (failure masking reports green on red)"
      end
      errors.concat(timeout_minutes_errors(label, job, "job #{job_id}"))
      errors.concat(strategy_errors(label, job, "job #{job_id}"))
      # Job-level `environment:` selects the environment whose secrets the
      # job receives and whose protection rules gate it. An
      # expression-selected environment (`environment: ${{ inputs.environment }}`,
      # `${{ matrix.env }}`, or a mapping whose name/url interpolates) lets
      # caller/matrix context name ANY environment -- e.g. a production
      # environment holding deploy secrets -- while the reusable author
      # intended one specific environment, and selects the deployed url
      # unscreened. The runner resolves it before any validating run: script
      # can screen it, the same pre-execution selection hole already banned
      # for shell:/working-directory:, one field over. Static names stay
      # legitimate (bare string or mapping with static name/url); only
      # ${{ }} interpolation anywhere in the environment value is banned.
      if collect_strings(job["environment"]).any? { |s| s.include?("${{") }
        errors << "#{label}: job #{job_id} environment must not interpolate unvalidated ${{ }} expressions (expression-selected environments expose any environment's secrets and bypass its protection rules)"
      end
      # Job-level `needs:` selects the job dependency graph the runner
      # builds before any job starts. An expression-selected needs
      # (`needs: ${{ fromJSON(inputs.needs) }}`, `${{ inputs.needs }}`,
      # `${{ matrix.need }}`, or a list element interpolating such an
      # expression) lets caller/matrix context drop a required upstream
      # verification job from the graph -- e.g. a template whose
      # `verify` job is meant to run only after `lint` and `security`
      # gate jobs quietly runs without them when the caller supplies an
      # empty needs list -- while the job's own static shape still
      # passes every other gate. The runner resolves the graph before
      # any validating run: script can screen it, the same
      # pre-execution selection hole already banned for
      # shell:/working-directory:/environment:, one field over, and the
      # same false-green loss the job-level if: ban closes through
      # dependency removal rather than whole-job gating. Static needs
      # stay legitimate (bare job name or list of static names); only
      # ${{ }} interpolation anywhere in the needs value (string or
      # list form) is banned.
      if collect_strings(job["needs"]).any? { |s| s.include?("${{") }
        errors << "#{label}: job #{job_id} needs must not interpolate unvalidated ${{ }} expressions (expression-selected needs drops required upstream verification jobs, the same false-green loss the job-level if: ban closes)"
      end
      # Job-level `secrets:` on a reusable-workflow call selects which
      # caller secrets the called workflow receives, and the runner
      # resolves it before any validating run script can screen it --
      # the same secret-selection hole already banned for
      # environment: (which environment's secrets the job receives),
      # one field over. The non-mapping form `secrets: inherit` passes
      # EVERY caller secret to the called workflow, bypassing the
      # called workflow's declared on.workflow_call.secrets contract
      # entirely (it can claim any secret name and receive it). An
      # explicit mapping ({NAME: "${{ secrets.NAME }}"}) stays
      # legitimate: it names each secret intentionally, exactly like a
      # static environment name. Only the inherit (non-mapping) form
      # is banned; any non-mapping value is rejected so a case or
      # spelling variant of inherit cannot slip through.
      #
      # The mapping form's VALUES are the same credential hole one
      # field over, through a different shape than every with: key
      # above: `secrets: {TOKEN: "${{ inputs.npm-token }}"}` forwards
      # a caller-supplied *input* -- a value the platform never
      # masks and echoes in the run's public inputs -- to the callee
      # as its secret, which then writes it to the runner (.npmrc,
      # git config, docker client config) exactly like the token:/
      # github-token: with: inputs the credential gate bans by
      # presence. `${{ matrix.* }}`, `${{ env.* }}`,
      # `${{ steps.*.outputs.* }}`, `${{ vars.* }}` and
      # `${{ github.event.* }}` values forward equally unmasked
      # caller/matrix-controlled material, a static literal value
      # embeds plaintext credential material in the YAML itself,
      # and a format()-wrapped or partial interpolation
      # (`prefix-${{ secrets.TOKEN }}`) transforms the secret
      # unscreened -- all evaluated by the runner before any
      # validating run: script can screen them. Only a whole-value
      # secrets-context reference stays legitimate -- the
      # sanctioned channel named above, plus the job's own
      # `${{ github.token }}` (a secret value the platform already
      # masks, forwarded whole, never transformed) -- so every
      # other mapping value is rejected. No shared template needs
      # to pass anything else this way; the named secrets mapping
      # with secrets-context values is the sanctioned channel.
      if job.key?("secrets") && !job["secrets"].is_a?(Hash)
        errors << "#{label}: job #{job_id} must not use secrets: inherit (passes all caller secrets to the called workflow, bypassing its declared secrets contract)"
      end
      if job["secrets"].is_a?(Hash)
        sanctioned_secret_value_re = /\A\$\{\{\s*(?:secrets\.[A-Za-z0-9_]+|github\.token)\s*\}\}\z/
        job["secrets"].each do |secret_name, secret_value|
          next if secret_value.is_a?(String) && secret_value.match?(sanctioned_secret_value_re)

          errors << "#{label}: job #{job_id} secrets mapping values must be secrets-context references, got #{secret_name.inspect} => #{secret_value.inspect} (a caller/matrix-selected or static secrets value forwards unmasked credential material to the callee, bypassing the with: credential gate through the secrets channel)"
        end
      end
      # Job outputs publish evaluated values to every dependent job
      # (and, for a reusable workflow, to its caller), so an outputs
      # value referencing secrets context moves a masked secret into
      # a plaintext channel the secrets: mapping gate cannot see --
      # the same credential hole one field over, through a field this
      # audit previously never inspected.
      errors.concat(outputs_secret_reference_errors(label, job["outputs"], "job #{job_id}"))
      steps = job["steps"].to_a
      steps.each do |step|
        errors.concat(case_variant_errors(label, step, STEP_STRUCTURAL_KEYS, "step #{step["name"].inspect}"))
        errors.concat(shell_interpolation_errors(label, step["shell"], "step #{step["name"].inspect}"))
        errors.concat(working_directory_interpolation_errors(label, step["working-directory"], SANCTIONED_STEP_WORKING_DIRECTORY_EXPRS, "step #{step["name"].inspect}"))
        if step.key?("continue-on-error") && step["continue-on-error"] != false
          errors << "#{label}: step #{step["name"].inspect} continue-on-error must be false (failure masking reports green on red)"
        end
        errors.concat(timeout_minutes_errors(label, step, "step #{step["name"].inspect}"))
        # Step-level `args:`/`entrypoint:` are the Docker-action step fields
        # that override the pinned action's executed command and arguments:
        # the runner launches the container with them before any validating
        # run: script can screen the value. A static override
        # (`entrypoint: /evil/entrypoint`) replaces the entrypoint the
        # 40-hex SHA pin was meant to vouch for, and an interpolated one
        # (`args: ${{ inputs.args }}`, `${{ matrix.entrypoint }}`) lets
        # caller/matrix context select the executed command unscreened --
        # the same pre-execution hole already banned for shell:/
        # script:/container:, one field over, and the same unpinned
        # execution the composite runs.args:/runs.entrypoint: ban above
        # closes one level up, except this audit never inspected step
        # args:/entrypoint: at all (the keys appeared in neither the
        # structural list nor any gate), so every one of those shapes
        # passed with zero errors while the runner executed the override.
        # No shared reusable uses a Docker action (every pinned step is a
        # JS/setup action or a run: step), so both keys are forbidden
        # outright in any value form, matching the composite ban; case
        # variants are rejected by the structural gate above.
        if step.is_a?(Hash) && step.key?("args")
          errors << "#{label}: step #{step["name"].inspect} must not specify args: (unpinned entrypoint execution bypasses the SHA pin audit)"
        end
        if step.is_a?(Hash) && step.key?("entrypoint")
          errors << "#{label}: step #{step["name"].inspect} must not specify entrypoint: (unpinned entrypoint execution bypasses the SHA pin audit)"
        end
        if step.key?("uses") && !step["uses"].to_s.match?(PINNED_ACTION_RE)
          errors << "#{label}: step #{step["name"].inspect} must pin uses to 40-hex SHA, got #{step["uses"].inspect}"
        end
        # Step env on an action (uses:) step is evaluated by the runner before
        # the action process starts, with no chance for a validating run:
        # script to screen the value. That is the same pre-action interpolation
        # hole banned at the top and job levels, one level down; a template
        # putting env: {FOO: "${{ inputs... }}"} on a checkout/setup action
        # passed this audit silently. Run: steps keep the sanctioned env
        # indirection (their own script validates the value), so only uses:
        # steps are banned. Static env on action steps stays legitimate.
        if step.key?("uses")
          step_env = step["env"]
          if step_env.is_a?(Hash) && step_env.values.any? { |v| v.to_s.include?("${{") }
            errors << "#{label}: step #{step["name"].inspect} env must not interpolate unvalidated ${{ }} expressions on an action (uses:) step"
          end
          errors.concat(action_with_destination_errors(label, step["with"], "step #{step["name"].inspect}"))
          # Credential-material with: keys (see CREDENTIAL_MATERIAL_WITH_KEYS)
          # on non-checkout actions: the checkout gate below bans
          # token:/ssh-key: for actions/checkout only, so the same material
          # on setup-node/github-script/docker-login (and, one input name
          # over, credentials:/aws-secret-access-key:/ssh-private-key: and
          # friends on auth/AWS/ssh actions) passed silently until this
          # generic gate. Checkout steps are exempt here (their dedicated
          # block covers them).
          unless step["uses"].to_s.downcase.start_with?("actions/checkout@")
            errors.concat(credential_with_errors(label, step, "step #{step["name"].inspect}"))
          end
          # Code-bearing with: script: on actions/github-script: the
          # interpolated value is expanded into the JavaScript the action
          # executes, before any validating run script can screen it.
          if step["uses"].to_s.downcase.start_with?("actions/github-script@")
            errors.concat(script_code_input_errors(label, step["with"], "step #{step["name"].inspect}"))
          end
        end
        # GitHub resolves owner/repo case-insensitively, so detect checkout
        # case-insensitively or Actions/Checkout@<sha> bypasses this gate.
        if step["uses"].to_s.downcase.start_with?("actions/checkout@") && step.dig("with", "persist-credentials") != false
          errors << "#{label}: step #{step["name"].inspect} actions/checkout must set persist-credentials: false"
        end
        if step["uses"].to_s.downcase.start_with?("actions/checkout@")
          errors.concat(persist_credentials_case_variant_errors(label, step, "step #{step["name"].inspect}"))
        end
        # Checkout must fetch the triggering repo at the triggering ref. A
        # repository:/ref: override (literal, ${{ }} expression, or case
        # variant — action inputs are case-insensitive) substitutes an
        # unpinned code source / revision that the later run: steps then
        # execute (install/test/lint), exactly like an unpinned action,
        # while persist-credentials: false still passes above. The
        # remaining caller-supplied checkout inputs are the same hole one
        # field over: path: selects the checkout destination, so a literal
        # ../sibling traversal or ${{ inputs.path }} writes the checked-out
        # tree (and its .git/config) into a sibling job's workspace or
        # runner-temp on the shared self-hosted pool -- the same traversal
        # class already banned for working-directory: -- while token:/ssh-key:
        # supply credential material checkout writes to the runner (git
        # config extraheader / ssh key file) before any validating run:
        # script can screen it, on a pool whose filesystem outlives the job.
        # Benign with: wiring (fetch-depth, clean, submodules, ...) stays
        # legitimate: those select repo-inherent content (depth, recursion,
        # LFS objects from the checked-out repo itself), not a
        # caller-chosen destination or credential.
        if step["uses"].to_s.downcase.start_with?("actions/checkout@")
          checkout_with = step["with"]
          if checkout_with.is_a?(Hash)
            checkout_keys = checkout_with.keys.map { |k| k.to_s.downcase.tr("_", "-") }
            if checkout_keys.include?("repository")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout repository: (unpinned code-source substitution bypasses the SHA pin audit)"
            end
            if checkout_keys.include?("ref")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout ref: (unpinned revision substitution bypasses the SHA pin audit)"
            end
            if checkout_keys.include?("path")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout path: (caller-selected checkout destination writes outside the job workspace on the shared self-hosted runner, bypassing the working-directory traversal audit)"
            end
            if checkout_keys.include?("token")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout token: (caller-supplied credential material is written to runner git config before any validating run script can screen it)"
            end
            if checkout_keys.include?("ssh-key")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout ssh-key: (caller-supplied key material is written to the shared runner filesystem before any validating run script can screen it)"
            end
            if checkout_keys.include?("ssh-known-hosts")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout ssh-known-hosts: (caller-supplied known-hosts material is written to the shared runner filesystem before any validating run script can screen it)"
            end
            if checkout_keys.include?("github-server-url")
              errors << "#{label}: step #{step["name"].inspect} must not override checkout github-server-url: (caller-selected clone server redirects checkout -- and its token auth -- to a caller-chosen host, bypassing the pinned code-source audit)"
            end
            # allow-unsafe-pr-checkout: is the pwn-request toggle on this
            # same action (see the destination-list note): checking out
            # fork PR code from pull_request_target/workflow_run and then
            # executing it under the base repo's token/secrets. Every
            # non-false value -- static true, "true", an
            # expression, a case-variant key or the underscore twin
            # (all normalised above) -- opts the shared pool into that
            # execution, so the key must hold boolean false or be
            # absent, exactly like the persist-credentials: false gate.
            checkout_with.each do |key, value|
              next unless key.to_s.downcase.tr("_", "-") == "allow-unsafe-pr-checkout"
              next if value == false

              errors << "#{label}: step #{step["name"].inspect} actions/checkout with: allow-unsafe-pr-checkout must be false (checking out fork pull-request code from pull_request_target/workflow_run and executing it in the trusted base-repo context is the pwn-request pattern -- it executes fork code on the shared self-hosted runner under the base repo's token and secrets)"
            end
          end
        end
        if step.key?("run") && step["run"].to_s.include?("${{")
          errors << "#{label}: step #{step["name"].inspect} must never interpolate ${{ }} directly inside run: (use env: indirection)"
        end
      end
    end
  end

  errors
end

# Audit a composite action for 40-hex SHA pinning, zero hosted-runner references, zero inline
# ${{ }} in run: blocks, and persist-credentials: false on any actions/checkout step (checkout
# credentials must never persist into the shared self-hosted runner git config).
def audit_composite_action_doc(label, data)
  errors = []
  unless data.is_a?(Hash)
    return ["#{label}: composite action YAML did not parse as a mapping"]
  end
  errors.concat(case_variant_errors(label, data, COMPOSITE_STRUCTURAL_KEYS, "composite action"))
  errors.concat(case_variant_errors(label, data["runs"], COMPOSITE_RUNS_STRUCTURAL_KEYS, "runs"))
  # Only composite actions are audited here. A Docker (`runs.using: docker` +
  # `runs.image:`) or JavaScript (`runs.using: node20` + `runs.main:`) action
  # executes an unpinned image/entrypoint with the caller's token and no
  # chance for a validating run: script to screen it -- the same unpinned
  # image execution already banned at job level via container:/services:.
  # It previously passed this audit whenever a `steps:` list was present.
  runs_node = data["runs"]
  runs_using = runs_node.is_a?(Hash) ? runs_node["using"] : nil
  unless runs_using == "composite"
    errors << "#{label}: runs.using must be composite (unpinned image execution bypasses the SHA pin audit), got #{runs_using.inspect}"
  end
  if runs_node.is_a?(Hash)
    if runs_node.key?("image")
      errors << "#{label}: must not specify runs.image: (unpinned image execution bypasses the SHA pin audit)"
    end
    if runs_node.key?("main")
      errors << "#{label}: must not specify runs.main: (unpinned entrypoint execution bypasses the SHA pin audit)"
    end
    %w[args entrypoint pre post].each do |docker_key|
      if runs_node.key?(docker_key)
        errors << "#{label}: must not specify runs.#{docker_key}: (unpinned entrypoint execution bypasses the SHA pin audit)"
      end
    end
  end
  if collect_strings(data).any? { |s| s.match?(HOSTED_RUNNER_RE) }
    errors << "#{label}: must not contain hosted-runner references"
  end
  # Composite outputs publish evaluated values to every calling job,
  # so a value referencing secrets context is the same plaintext
  # secrets channel as job outputs in workflows, one level down.
  composite_outputs = outputs_node_case_insensitive(data)
  errors.concat(defined_output_definition_case_variant_errors(label, composite_outputs, "composite action"))
  errors.concat(defined_outputs_secret_reference_errors(label, composite_outputs, "composite action"))
  steps = data.dig("runs", "steps").to_a
  if steps.empty?
    errors << "#{label}: composite action must declare steps"
  end
  steps.each do |step|
    errors.concat(case_variant_errors(label, step, STEP_STRUCTURAL_KEYS, "step #{step["name"].inspect}"))
    errors.concat(shell_interpolation_errors(label, step["shell"], "step #{step["name"].inspect}"))
    errors.concat(working_directory_interpolation_errors(label, step["working-directory"], SANCTIONED_STEP_WORKING_DIRECTORY_EXPRS, "step #{step["name"].inspect}"))
    if step.key?("continue-on-error") && step["continue-on-error"] != false
      errors << "#{label}: step #{step["name"].inspect} continue-on-error must be false (failure masking reports green on red)"
    end
    errors.concat(timeout_minutes_errors(label, step, "step #{step["name"].inspect}"))
    # Same Docker step args:/entrypoint: override hole as in workflows
    # (see the workflow step gate): these step fields replace the pinned
    # action's executed command/arguments before any validating run:
    # script can screen them, one level down from the runs.args:/
    # runs.entrypoint: ban above.
    if step.is_a?(Hash) && step.key?("args")
      errors << "#{label}: step #{step["name"].inspect} must not specify args: (unpinned entrypoint execution bypasses the SHA pin audit)"
    end
    if step.is_a?(Hash) && step.key?("entrypoint")
      errors << "#{label}: step #{step["name"].inspect} must not specify entrypoint: (unpinned entrypoint execution bypasses the SHA pin audit)"
    end
    if step.key?("uses") && !step["uses"].to_s.match?(PINNED_ACTION_RE)
      errors << "#{label}: step #{step["name"].inspect} must pin action to 40-hex SHA, got #{step["uses"].inspect}"
    end
    # Same pre-action env hole as in workflows: interpolation on a uses: step
    # reaches the action unscreened by any run: validation script.
    if step.key?("uses")
      step_env = step["env"]
      if step_env.is_a?(Hash) && step_env.values.any? { |v| v.to_s.include?("${{") }
        errors << "#{label}: step #{step["name"].inspect} env must not interpolate unvalidated ${{ }} expressions on an action (uses:) step"
      end
      errors.concat(action_with_destination_errors(label, step["with"], "step #{step["name"].inspect}"))
      # Same credential-material hole as in workflows (checkout steps
      # exempt: their dedicated block below covers them).
      unless step["uses"].to_s.downcase.start_with?("actions/checkout@")
        errors.concat(credential_with_errors(label, step, "step #{step["name"].inspect}"))
      end
      # Same code-bearing-input hole as in workflows: interpolation in the
      # script: input of a github-script step inside a composite expands
      # into the JavaScript the action executes.
      if step["uses"].to_s.downcase.start_with?("actions/github-script@")
        errors.concat(script_code_input_errors(label, step["with"], "step #{step["name"].inspect}"))
      end
    end
    if step["uses"].to_s.downcase.start_with?("actions/checkout@") && step.dig("with", "persist-credentials") != false
      errors << "#{label}: step #{step["name"].inspect} actions/checkout must set persist-credentials: false"
    end
    if step["uses"].to_s.downcase.start_with?("actions/checkout@")
      errors.concat(persist_credentials_case_variant_errors(label, step, "step #{step["name"].inspect}"))
    end
    # Same code-source substitution hole as in workflows: repository:/ref:
    # on a composite checkout step checks out unpinned code the composite's
    # own run: steps then execute, and path:/token:/ssh-key: select the
    # caller-chosen destination and credential material checkout writes to
    # the shared runner before any validating run: script can screen it.
    # Keys matched case-insensitively.
    if step["uses"].to_s.downcase.start_with?("actions/checkout@")
      checkout_with = step["with"]
      if checkout_with.is_a?(Hash)
        checkout_keys = checkout_with.keys.map { |k| k.to_s.downcase.tr("_", "-") }
        if checkout_keys.include?("repository")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout repository: (unpinned code-source substitution bypasses the SHA pin audit)"
        end
        if checkout_keys.include?("ref")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout ref: (unpinned revision substitution bypasses the SHA pin audit)"
        end
        if checkout_keys.include?("path")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout path: (caller-selected checkout destination writes outside the job workspace on the shared self-hosted runner, bypassing the working-directory traversal audit)"
        end
        if checkout_keys.include?("token")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout token: (caller-supplied credential material is written to runner git config before any validating run script can screen it)"
        end
        if checkout_keys.include?("ssh-key")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout ssh-key: (caller-supplied key material is written to the shared runner filesystem before any validating run script can screen it)"
        end
        if checkout_keys.include?("ssh-known-hosts")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout ssh-known-hosts: (caller-supplied known-hosts material is written to the shared runner filesystem before any validating run script can screen it)"
        end
        if checkout_keys.include?("github-server-url")
          errors << "#{label}: step #{step["name"].inspect} must not override checkout github-server-url: (caller-selected clone server redirects checkout -- and its token auth -- to a caller-chosen host, bypassing the pinned code-source audit)"
        end
        # Same allow-unsafe-pr-checkout: pwn-request toggle as in
        # workflows (see the destination-list note): every non-false
        # value, in any case or separator spelling, must be rejected
        # so a composite checkout cannot opt the shared pool into
        # executing fork code under the base repo's token/secrets.
        checkout_with.each do |key, value|
          next unless key.to_s.downcase.tr("_", "-") == "allow-unsafe-pr-checkout"
          next if value == false

          errors << "#{label}: step #{step["name"].inspect} actions/checkout with: allow-unsafe-pr-checkout must be false (checking out fork pull-request code from pull_request_target/workflow_run and executing it in the trusted base-repo context is the pwn-request pattern -- it executes fork code on the shared self-hosted runner under the base repo's token and secrets)"
        end
      end
    end
    if step.key?("run") && step["run"].to_s.include?("${{")
      errors << "#{label}: step #{step["name"].inspect} must pass inputs via env: rather than inline ${{ }} in run:"
    end
  end
  errors
end

# Self-test the validator against synthetic valid and defective workflow/template fixtures
# so workflow-templates/** and concurrency/injection gates are non-vacuous even when workflow-templates/ is empty.
valid_template_fixture = YAML.safe_load(<<~YAML, aliases: false)
  name: Template Fixture
  on:
    push:
      branches: [main]
    pull_request:
  concurrency:
    group: ci-${{ github.repository }}-${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
  permissions:
    contents: read
  jobs:
    verify:
      permissions:
        contents: read
      runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
      steps:
        - name: Checkout
          uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
          with:
            persist-credentials: false
        - name: Check
          env:
            CMD: "pytest -q"
          run: bash --noprofile --norc -eo pipefail -c "$CMD"
YAML
assert_true(
  audit_workflow_or_template_doc("valid-template.yml", valid_template_fixture, require_workflow_call: false).empty?,
  "valid template fixture must pass audit_workflow_or_template_doc"
)

# Pinned remote and local job-level reusable calls are legitimate and must pass.
[
  ["pinned-job-uses", "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262"],
  ["local-job-uses", "./.github/workflows/reusable-python-ci.yml"]
].each do |case_name, job_uses|
  doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => job_uses } }
  )
  assert_true(
    audit_workflow_or_template_doc(case_name, doc, require_workflow_call: false).empty?,
    "valid #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# The sanctioned runs-on expression (fromJSON of the runs-on input, whose
# default the per-workflow contracts pin to the self-hosted pool) is
# legitimate and must pass; only other runs-on interpolation is banned.
assert_true(
  audit_workflow_or_template_doc(
    "sanctioned-runs-on-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on" => "${{ fromJSON(inputs.runs-on) }}")
      }
    ),
    require_workflow_call: false
  ).empty?,
  "sanctioned fromJSON(inputs.runs-on) runs-on must pass audit_workflow_or_template_doc"
)

# A static runs-on-group name is legitimate and must pass; only
# expression-selected group interpolation is banned, mirroring the
# static runs-on labels above.
assert_true(
  audit_workflow_or_template_doc(
    "static-runs-on-group-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on-group" => "ci-pool")
      }
    ),
    require_workflow_call: false
  ).empty?,
  "static runs-on-group must pass audit_workflow_or_template_doc"
)

# Explicit continue-on-error: false (job and step) documents do-not-mask
# intent and must pass; only truthy/interpolated masking is banned.
assert_true(
  audit_workflow_or_template_doc(
    "continue-on-error-false-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "continue-on-error" => false,
          "steps" => [{ "name" => "Check", "continue-on-error" => false, "run" => "true" }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "explicit continue-on-error: false must pass audit_workflow_or_template_doc"
)

# Bounded static timeouts and the sanctioned inputs.timeout-minutes wiring
# (whose default the per-workflow contracts pin to 1..60) are legitimate and
# must pass; only unbounded or other expression-selected timeouts are banned.
assert_true(
  audit_workflow_or_template_doc(
    "static-timeout-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "timeout-minutes" => 15,
          "steps" => [{ "name" => "Check", "timeout-minutes" => 5, "run" => "true" }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "static timeout-minutes within 1..60 must pass audit_workflow_or_template_doc"
)
assert_true(
  audit_workflow_or_template_doc(
    "sanctioned-timeout-expression-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => "${{ inputs.timeout-minutes }}")
      }
    ),
    require_workflow_call: false
  ).empty?,
  "sanctioned ${{ inputs.timeout-minutes }} timeout must pass audit_workflow_or_template_doc"
)

# A static strategy.matrix (literal dimension lists plus static
# fail-fast/max-parallel) is legitimate and must pass; only
# expression-selected matrix fan-out is banned, because the matrix is
# evaluated before any validating run script can screen it and feeds
# every matrix.* context in the job.
assert_true(
  audit_workflow_or_template_doc(
    "static-matrix-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => {
            "matrix" => { "python" => ["3.11", "3.12"] },
            "fail-fast" => false,
            "max-parallel" => 2
          }
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "static strategy.matrix must pass audit_workflow_or_template_doc"
)

# A static job needs (bare name, or list of static names) is legitimate
# and must pass; only ${{ }} interpolation of the dependency graph is
# banned, because the expression lets caller/matrix context drop a
# required upstream verification job from the graph before any
# validating run script can screen it -- the same false-green loss the
# job-level if: ban closes, through dependency removal rather than
# whole-job gating.
[
  { "needs" => "lint" },
  { "needs" => ["lint", "security"] }
].each_with_index do |needs_job, idx|
  assert_true(
    audit_workflow_or_template_doc(
      "static-needs-#{idx}",
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge(needs_job)
        }
      ),
      require_workflow_call: false
    ).empty?,
    "static job needs #{idx} must pass audit_workflow_or_template_doc"
  )
end

# Step-level if: gating optional cache/lint steps on inputs is legitimate
# and must keep passing; only job-level if: (whole-job suppression) is banned.
assert_true(
  audit_workflow_or_template_doc(
    "step-if-optional-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Check", "if" => "${{ inputs.cache != '' }}", "run" => "true" }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "step-level if: on optional steps must pass audit_workflow_or_template_doc"
)

# A static job environment (bare name, or name mapping with a static url) is
# legitimate and must pass; only ${{ }} interpolation of the environment is
# banned, because the expression selects which environment's secrets the job
# receives before any validating run script can screen it.
[
  { "environment" => "staging" },
  { "environment" => { "name" => "staging", "url" => "https://staging.example.invalid" } }
].each_with_index do |env_job, idx|
  assert_true(
    audit_workflow_or_template_doc(
      "static-environment-#{idx}",
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge(env_job)
        }
      ),
      require_workflow_call: false
    ).empty?,
    "static job environment #{idx} must pass audit_workflow_or_template_doc"
  )
end

# An explicit named secrets mapping on a reusable-call job is legitimate
# and must pass: it names each secret intentionally
# ({NAME: "${{ secrets.NAME }}"}), unlike secrets: inherit, which passes
# every caller secret and bypasses the called workflow's declared
# on.workflow_call.secrets contract.
assert_true(
  audit_workflow_or_template_doc(
    "named-secrets-mapping",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => {
          "permissions" => { "contents" => "read" },
          "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262",
          "secrets" => { "TOKEN" => "${{ secrets.TOKEN }}" }
        }
      }
    ),
    require_workflow_call: false
  ).empty?,
  "explicit named secrets mapping on a reusable-call job must pass audit_workflow_or_template_doc"
)

# A whole-value github.token secrets mapping value is legitimate and
# must pass: it forwards the job's own masked token verbatim, unlike
# inputs/matrix/static values which forward unmasked material.
assert_true(
  audit_workflow_or_template_doc(
    "named-secrets-github-token",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => {
          "permissions" => { "contents" => "read" },
          "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262",
          "secrets" => { "TOKEN" => "${{ github.token }}" }
        }
      }
    ),
    require_workflow_call: false
  ).empty?,
  "secrets mapping value forwarding whole github.token must pass audit_workflow_or_template_doc"
)

# Static and step-output job/workflow outputs (versions, URLs, checksums)
# are legitimate and must pass; only outputs publishing a secrets-context
# reference are banned, because they move a masked secret into a plaintext
# output every dependent job (and, for a reusable workflow, the caller) can
# read -- the leak channel the secrets mapping value gate cannot see.
[
  { "version" => "1.2.3" },
  { "version" => "${{ steps.build.outputs.version }}" },
  { "version" => "rel-${{ steps.build.outputs.version }}" },
  { "sha" => "${{ github.sha }}" }
].each_with_index do |outputs, idx|
  assert_true(
    audit_workflow_or_template_doc(
      "static-job-outputs-#{idx}",
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => outputs)
        }
      ),
      require_workflow_call: false
    ).empty?,
    "static/step-output job outputs #{idx} must pass audit_workflow_or_template_doc"
  )
end
assert_true(
  audit_workflow_or_template_doc(
    "static-workflow-call-outputs",
    valid_template_fixture.merge(
      "on" => {
        "workflow_call" => {
          "outputs" => { "version" => { "description" => "Release version", "value" => "${{ jobs.verify.outputs.version }}" } }
        }
      }
    ),
    require_workflow_call: false
  ).empty?,
  "workflow_call outputs forwarding a job output must pass audit_workflow_or_template_doc"
)

# Static top-level env (no expression interpolation) is legitimate and must pass.
assert_true(
  audit_workflow_or_template_doc(
    "static-top-level-env",
    valid_template_fixture.merge("env" => { "PIP_DISABLE_PIP_VERSION_CHECK" => "1", "PYTHONDONTWRITEBYTECODE" => "1" }),
    require_workflow_call: false
  ).empty?,
  "static top-level env must pass audit_workflow_or_template_doc"
)

# Static env on an action (uses:) step is legitimate and must pass.
assert_true(
  audit_workflow_or_template_doc(
    "static-uses-step-env",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false }, "env" => { "CI" => "true" } }
          ]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "static env on a uses: step must pass audit_workflow_or_template_doc"
)

# Env indirection on a run: step is the sanctioned pattern (validated by the
# run script itself) and must keep passing; only action steps are banned.
assert_true(
  audit_workflow_or_template_doc(
    "run-step-env-indirection",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Check", "env" => { "CMD" => "${{ inputs.cmd }}" }, "run" => "bash --noprofile --norc -eo pipefail -c \"$CMD\"" }
          ]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "env indirection on a run: step must pass audit_workflow_or_template_doc"
)

# Uppercase env var NAMES (keys inside an `env:` mapping) are legitimate and
# must not be mistaken for case-variant structural keys.
assert_true(
  audit_workflow_or_template_doc(
    "uppercase-env-var-names-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Check", "env" => { "RUN" => "1", "USES" => "x" }, "run" => "bash --noprofile --norc -eo pipefail -c \"true\"" }
          ]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "uppercase env var names inside env: must pass audit_workflow_or_template_doc"
)

# Job-level concurrency that is itself SHA-keyed with non-cancelling main is compliant.
job_conc_ok = valid_template_fixture.merge(
  "jobs" => {
    "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "concurrency" => { "group" => "ci-${{ github.repository }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}", "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}" }
    )
  }
)
assert_true(
  audit_workflow_or_template_doc("job-concurrency-ok", job_conc_ok, require_workflow_call: false).empty?,
  "SHA-keyed job-level concurrency must pass audit_workflow_or_template_doc"
)

# The SHA-key expression inside a larger evaluated expression (e.g. wrapped
# in format(...)) still keys main on github.sha at runtime and must pass;
# only literal-text smuggling of the mandated substring (below) is banned.
assert_true(
  audit_workflow_or_template_doc(
    "concurrency-group-format-wrapped-sha-key",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ format('{0}', github.ref == 'refs/heads/main' && github.sha || github.ref) }}",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}"
      }
    ),
    require_workflow_call: false
  ).empty?,
  "SHA-key expression wrapped in format(...) must pass audit_workflow_or_template_doc"
)

# Checkout with only depth/persist inputs (fetch-depth via inputs) is compliant:
# the repository/ref override ban must stay narrow and not flag benign with: wiring.
assert_true(
  audit_workflow_or_template_doc(
    "checkout-fetch-depth-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "fetch-depth" => "${{ inputs.fetch-depth }}" } }
          ]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "checkout with fetch-depth interpolation and no repository/ref override must pass audit_workflow_or_template_doc"
)

# Static shell selection (bare interpreter and documented `bash -e {0}` form)
# is legitimate and must pass; only caller-controlled shell interpolation is banned.
["bash", "bash -e {0}"].each_with_index do |static_shell, idx|
  assert_true(
    audit_workflow_or_template_doc(
      "static-shell-#{idx}",
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge(
            "steps" => [{ "name" => "Check", "shell" => static_shell, "run" => "true" }]
          )
        }
      ),
      require_workflow_call: false
    ).empty?,
    "static shell #{static_shell.inspect} must pass audit_workflow_or_template_doc"
  )
end

# Static defaults.run.shell is legitimate and must pass.
assert_true(
  audit_workflow_or_template_doc(
    "static-defaults-shell",
    valid_template_fixture.merge("defaults" => { "run" => { "shell" => "bash" } }),
    require_workflow_call: false
  ).empty?,
  "static defaults.run.shell must pass audit_workflow_or_template_doc"
)

# Static and sanctioned-expression working-directory values are legitimate
# and must pass: step-level static paths and ${{ github.workspace }} /
# ${{ runner.temp }} (including a workspace-relative composition), and the
# sanctioned ${{ inputs.working-directory }} form at defaults.run level
# (whose input default the per-workflow contracts pin to ".").
[
  ["step-wd-static", { "name" => "Check", "working-directory" => "sub/dir", "run" => "true" }],
  ["step-wd-workspace", { "name" => "Check", "working-directory" => "${{ github.workspace }}", "run" => "true" }],
  ["step-wd-workspace-sub", { "name" => "Check", "working-directory" => "${{ github.workspace }}/sub", "run" => "true" }],
  ["step-wd-runner-temp", { "name" => "Check", "working-directory" => "${{ runner.temp }}", "run" => "true" }]
].each do |case_name, step|
  assert_true(
    audit_workflow_or_template_doc(
      case_name,
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step])
        }
      ),
      require_workflow_call: false
    ).empty?,
    "sanctioned working-directory #{case_name} must pass audit_workflow_or_template_doc"
  )
end
assert_true(
  audit_workflow_or_template_doc(
    "defaults-wd-inputs-sanctioned",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "defaults" => { "run" => { "working-directory" => "${{ inputs.working-directory }}" } }
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "sanctioned defaults.run.working-directory ${{ inputs.working-directory }} must pass audit_workflow_or_template_doc"
)

# Static and sanctioned-expression action with: destination values are
# legitimate and must pass: a static cache path, the runner.temp /
# github.workspace destinations every shared reusable wires setup-uv,
# pnpm/action-setup and actions/cache to, and the sanctioned
# ${{ inputs.working-directory }} composition the Swift cache path uses
# (whose input default the per-workflow contracts pin to "."). Non-
# destination with: wiring stays legitimate too -- cache key/restore-keys
# and cache-dependency-path interpolation are not filesystem destinations
# and must not be flagged by the destination gate.
[
  ["static-cache-path", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "path" => "dist", "key" => "static-key" }],
  ["runner-temp-destinations", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "cache-local-path" => "${{ runner.temp }}/uv-cache", "tool-dir" => "${{ runner.temp }}/uv-tools", "tool-bin-dir" => "${{ runner.temp }}/uv-tool-bin" }],
  ["runner-temp-cache-path", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "path" => "${{ runner.temp }}/pip-cache\n${{ runner.temp }}/uv-cache", "key" => "python-${{ inputs.cache }}-${{ runner.arch }}" }],
  ["workspace-destination", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "path" => "${{ github.workspace }}/dist" }],
  ["inputs-working-directory-destination", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "path" => "${{ inputs.working-directory }}/.build" }],
  ["cache-dependency-path-not-a-destination", "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", { "cache-dependency-path" => "${{ inputs.cache-dependency-path }}" }],
  ["static-with-working-directory", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "working-directory" => "vendor" }],
  ["sanctioned-with-working-directory", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "working-directory" => "${{ inputs.working-directory }}" }],
  ["static-with-uv-venv", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "uv-venv" => "venv" }],
  ["runner-temp-with-uv-venv", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "uv-venv" => "${{ runner.temp }}/venv" }],
  ["static-with-version-files", "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", { "node-version-file" => ".nvmrc" }],
  ["static-with-python-version-file", "actions/setup-python@a26af69be951a213d495a4c3e4e0fb9b9ee58f0c", { "python-version-file" => ".python-version" }],
  ["sentinel-package-json-file", "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", { "package_json_file" => "__resolved_by_workflow__" }],
  ["static-with-registry-url", "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", { "registry-url" => "https://registry.npmjs.org/" }],
  ["static-docker-build-destinations", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "context" => ".", "dockerfile" => "./Dockerfile", "cache-to" => "type=local,dest=./build-cache", "cache-from" => "type=local,src=./build-cache" }],
  ["static-docker-build-file-outputs-secret-files", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "file" => "./Dockerfile", "outputs" => "type=local,dest=./build-out", "secret-files" => "npmrc=./.npmrc" }],
  ["runner-temp-dockerfile", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "dockerfile" => "${{ runner.temp }}/Dockerfile" }],
  ["runner-temp-build-push-file", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "file" => "${{ runner.temp }}/Dockerfile" }],
  ["static-docker-build-tags-build-args-contexts", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "tags" => "ghcr.io/awkronos/app:latest", "build-args" => "VERSION=1.2.3", "build-contexts" => "app=./app" }],
  ["static-docker-login-registry", "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "registry" => "ghcr.io", "username" => "ci" }],
  ["static-version-file-family", "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", { "go-version-file" => "go.mod" }],
  ["static-jdkfile-global-json-file", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", { "jdkfile" => "./.jdkfile", "global-json-file" => "./global.json" }],
  ["static-metadata-images-bake-file", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "images" => "ghcr.io/awkronos/app", "bake-file" => "./docker-bake.hcl" }],
  ["static-buildx-endpoint", "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "endpoint" => "docker-container" }],
  ["static-package-json-file", "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", { "package-json-file" => "./package.json" }],
  ["runner-temp-cache-local-path", "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", { "cache_local_path" => "${{ runner.temp }}/pnpm-cache" }],
  ["static-version-file", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", { "version-file" => ".python-version" }],
  ["static-settings-path", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", { "settings-path" => "./settings.xml" }],
  ["runner-temp-cache-directory", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", { "cache-directory" => "${{ runner.temp }}/nuget-cache" }],
  ["static-source-url", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", { "source-url" => "https://api.nuget.org/v3/index.json" }],
  ["static-github-api-url", "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", { "github-api-url" => "https://api.github.com" }],
  ["static-release-files", "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", { "files" => "dist/*.tar.gz" }],
  ["static-asset-path", "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", { "asset_path" => "./dist/app.tar.gz" }],
  ["static-artifact-name-pattern", "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", { "name" => "build-output", "pattern" => "build-*", "repository" => "awkronos/example", "run-id" => "1234567890" }],
  ["static-release-body-path-tag-commitish", "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", { "body_path" => "./notes.md", "tag_name" => "v1.2.3", "target_commitish" => "main" }],
  ["runner-temp-body-path", "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", { "body-path" => "${{ runner.temp }}/notes.md", "issue-number" => 42 }],
  ["static-build-push-builder-platforms", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "builder" => "default", "platforms" => "linux/amd64" }],
  ["static-upload-url", "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", { "upload_url" => "https://api.github.com/repos/awkronos/example/releases/1/assets" }],
  ["nondestination-release-body-draft", "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", { "body" => "${{ inputs.release-notes }}", "draft" => "${{ inputs.draft }}" }],
  ["static-aws-region", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", { "aws-region" => "us-east-1" }],
  ["static-aws-session-wiring", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", { "role-duration-seconds" => "3600", "mask-aws-account-id" => "true" }],
  ["static-azure-wiring", "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", { "environment" => "AzureUSGovernment", "allow-no-subscriptions" => "true", "enable-AzPSSession" => "true", "mask-client-id" => "true" }],
  ["static-app-token-wiring", "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", { "owner" => "awkronos", "skip-token-revoke" => "true" }],
  ["static-google-token-wiring", "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", { "token_format" => "access_token", "access_token_lifetime" => "3600s", "id_token_include_email" => "true" }],
  ["static-docker-login-wiring", "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "logout" => "true", "ecr" => "true" }],
  ["static-go-download-base-url", "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", { "go-download-base-url" => "https://go.dev/dl" }],
  ["static-cosign-install-dir", "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", { "install-dir" => "/usr/local/bin" }],
  ["static-build-push-target-network", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "target" => "runtime", "network" => "default" }],
  ["static-buildx-driver", "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "driver" => "docker-container" }],
  ["static-metadata-flavor", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "flavor" => "latest=false" }],
  ["static-create-pr-branch-base", "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", { "branch" => "create-pull-request/patch", "base" => "main" }],
  ["static-comment-id", "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", { "comment-id" => "1234567890" }],
  ["static-asset-name", "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", { "asset_name" => "app.tar.gz" }],
  ["static-attest-subject", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", { "subject-name" => "ghcr.io/awkronos/app", "subject-digest" => "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }],
  ["static-anchore-image-output-file", "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "image" => "ghcr.io/awkronos/app:latest", "output-file" => "scan.sarif" }],
  ["static-codeql-config-file-db-location", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "config-file" => "./codeql-config.yml", "db-location" => "${{ runner.temp }}/codeql-db" }],
  ["static-aws-http-proxy", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", { "http-proxy" => "http://proxy.internal:8080" }],
  ["static-trivy-scanner-destinations", "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "scan-ref" => ".", "image-ref" => "alpine:3.19", "cache-dir" => "${{ runner.temp }}/trivy-cache", "docker-host" => "unix:///var/run/docker.sock" }],
  ["static-anchore-sbom-vex-config", "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "sbom" => "./sbom.json", "vex" => "./vex.json", "config" => "./grype.yaml" }],
  ["static-trivy-output-template-config", "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "output" => "results.sarif", "template" => "@/contrib/sarif.tpl", "trivy-config" => "./trivy.yaml" }],
  ["static-trivy-input-tfvars-ignores", "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "input" => "app.tar", "tf-vars" => "./terraform.tfvars", "trivyignores" => ".trivyignore", "ignore-policy" => "./policy.rego", "skip-dirs" => "vendor", "skip-files" => "README.md" }],
  ["static-sbom-artifact-name", "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "artifact-name" => "sbom.json", "output-file" => "sbom.json" }],
  ["static-trivy-severity-exit-code", "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "severity" => "CRITICAL,HIGH", "exit-code" => "1" }],
  ["static-anchore-severity-cutoff-fail-build", "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "severity-cutoff" => "HIGH", "fail-build" => "true" }],
  ["static-snyk-severity-threshold-fail-on-issues", "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", { "severity-threshold" => "high", "fail-on-issues" => "true" }],
  ["static-scorecard-results-file", "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "results_file" => "results.sarif" }],
  ["static-trivy-check-selection", "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "scan-type" => "image", "scanners" => "vuln,secret", "vuln-type" => "os,library", "ignore-unfixed" => "false", "format" => "sarif", "limit-severities-for-sarif" => "HIGH,CRITICAL", "skip-setup-trivy" => "false" }],
  ["static-codeql-check-selection", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "tools" => "linked", "languages" => "javascript-typescript", "queries" => "security-extended", "quality-queries" => "quality", "packs" => "codeql/javascript-queries", "registries" => "ghcr.io", "build-mode" => "autobuild", "analysis-kinds" => "code-scanning", "source-root" => "." }],
  ["static-lean-action-check-selection", "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", { "auto-config" => "true", "build" => "true", "test" => "true", "lint" => "true", "mk_all-check" => "true", "leanchecker" => "true", "nanoda" => "true", "axiom-audit" => "true", "build-args" => "MyProject", "test-args" => "--root MyProject", "lint-args" => "--quiet", "leanchecker-args" => "--verbose", "mk_all-args" => "--check", "nanoda-allow-sorry" => "false", "axiom-audit-allow" => "sorryAx", "axiom-audit-root" => "MyProject", "lake-package-directory" => "." }],
  ["static-sarif-file", "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", { "sarif_file" => "results.sarif", "category" => "security" }],
  ["runner-temp-sarif-file", "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", { "sarif_file" => "${{ runner.temp }}/results.sarif" }],
  ["static-codeql-analyze-selection", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "category" => "code-scanning", "upload" => "always" }],
  ["static-upload-sarif-checkout-path", "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", { "checkout_path" => "${{ github.workspace }}" }],
  ["static-setup-java-jdk-file-java-version-file", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", { "jdk-file" => "./jdk.tar.gz", "java-version-file" => ".java-version" }],
  ["static-setup-java-mvn-destinations", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", { "mvn-repositories" => "central:https://repo.maven.apache.org/maven2:false", "mvn-plugin-repositories" => "plugins:https://repo.maven.apache.org/maven2:false", "mvn-mirrors" => "mirror:https://repo.maven.apache.org/maven2:central" }],
  ["static-build-push-iidfile-metadata-file", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "iidfile" => "./image-id.txt", "metadata-file" => "./build-metadata.json" }],
  ["static-aws-output-env-credentials", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", { "output-env-credentials" => "true" }],
  ["static-setup-dotnet-cache-package-directories", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", { "cache-package-directories" => "~/.nuget/packages" }],
  ["static-build-push-add-hosts-allow", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "add-hosts" => "docker:10.180.0.1", "allow" => "network.host" }],
  ["static-aws-sts-endpoint-web-identity-token-file", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", { "sts-endpoint" => "https://sts.amazonaws.com", "web-identity-token-file" => "/run/secrets/oidc-token" }],
  ["static-setup-node-always-auth", "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", { "always-auth" => "true" }]
].each do |case_name, action_uses, with_inputs|
  assert_true(
    audit_workflow_or_template_doc(
      case_name,
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge(
            "steps" => [{ "name" => "Setup", "uses" => action_uses, "with" => with_inputs }]
          )
        }
      ),
      require_workflow_call: false
    ).empty?,
    "sanctioned action with: destination #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Static and sanctioned-expression job-level with: destination values are
# legitimate and must pass: a template forwarding its own sanctioned
# inputs.working-directory to a pinned reusable (whose input default the
# callee contracts pin to ".", same as defaults.run working-directory), a
# static destination, and non-destination job-with wiring (versions,
# cache-dependency-path) stay legitimate.
[
  ["job-with-static-destination", { "working-directory" => "vendor" }],
  ["job-with-sanctioned-working-directory", { "working-directory" => "${{ inputs.working-directory }}" }],
  ["job-with-runner-temp-destination", { "path" => "${{ runner.temp }}/cache" }],
  ["job-with-nondestination-wiring", { "node-version" => "${{ inputs.node-version }}", "cache-dependency-path" => "${{ inputs.cache-dependency-path }}" }]
].each do |case_name, job_with_inputs|
  assert_true(
    audit_workflow_or_template_doc(
      case_name,
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => job_with_inputs }
        }
      ),
      require_workflow_call: false
    ).empty?,
    "sanctioned job with: wiring #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# A static github-script script: (multiline JS with no ${{ }} interpolation)
# is legitimate and must pass: the code is authored in the template itself
# and executed verbatim. A `script:`-named input on a non-github-script
# action is likewise out of scope and must not be flagged by the
# code-bearing-input gate.
[
  ["github-script-static-script-ok", "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", { "script" => "const issues = await github.rest.issues.listForRepo({ owner: context.repo.owner, repo: context.repo.repo });\nconsole.log(issues.data.length);\n" }],
  ["non-github-script-script-key-out-of-scope", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "script" => "${{ inputs.script }}" }],
  ["docker-login-username-only-ok", "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", { "registry" => "ghcr.io", "username" => "ci" }],
  ["setup-java-server-username-only-ok", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", { "server-username" => "ci", "gpg-private-key-name" => "ci-signing-key" }],
  ["non-credential-similar-name-ok", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", { "token-count" => "1", "service-account-name" => "ci" }]
].each do |case_name, action_uses, with_inputs|
  assert_true(
    audit_workflow_or_template_doc(
      case_name,
      valid_template_fixture.merge(
        "jobs" => {
          "verify" => valid_template_fixture.dig("jobs", "verify").merge(
            "steps" => [{ "name" => "Script", "uses" => action_uses, "with" => with_inputs }]
          )
        }
      ),
      require_workflow_call: false
    ).empty?,
    "static github-script script #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Uppercase checkout spelling with persist-credentials: false is compliant.
uppercase_ok = valid_template_fixture.merge(
  "jobs" => {
    "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [
        { "name" => "Checkout", "uses" => "Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false } }
      ]
    )
  }
)
assert_true(
  audit_workflow_or_template_doc("uppercase-checkout-ok", uppercase_ok, require_workflow_call: false).empty?,
  "uppercase Actions/Checkout with persist-credentials: false must pass audit_workflow_or_template_doc"
)

# A case-variant duplicate persist-credentials key set to false beside the
# canonical false is unambiguous (every resolution agrees credentials do not
# persist) and must keep passing; only a non-false case-variant value is
# the bypass (see the bad-case fixtures below).
assert_true(
  audit_workflow_or_template_doc(
    "case-variant-persist-credentials-both-false-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "Persist-Credentials" => false } }
          ]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "case-variant duplicate persist-credentials both false must pass audit_workflow_or_template_doc"
)

[
  [
    "missing-sha-main-key",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ github.ref }}",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}"
      }
    ),
    "concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "cancel-main-true",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}",
        "cancel-in-progress" => true
      }
    ),
    "concurrency.cancel-in-progress"
  ],
  [
    "inline-run-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Bad", "run" => "echo ${{ inputs.cmd }}" }
          ]
        )
      }
    ),
    "must never interpolate ${{ }} directly inside run:"
  ],
  [
    "unpinned-action",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "BadPin", "uses" => "actions/checkout@v4" }
          ]
        )
      }
    ),
    "must pin uses to 40-hex SHA"
  ],
  [
    "hosted-runner",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on" => "ubuntu-latest")
      }
    ),
    "must not reference GitHub-hosted runner labels"
  ],
  [
    "unpinned-job-uses-main",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@main" }
      }
    ),
    "must pin uses to 40-hex SHA"
  ],
  [
    "unpinned-job-uses-tag",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@v1" }
      }
    ),
    "must pin uses to 40-hex SHA"
  ],
  [
    "job-concurrency-string",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("concurrency" => "my-group")
      }
    ),
    "job verify concurrency must be a mapping"
  ],
  [
    "job-concurrency-hash-cancel",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "concurrency" => { "group" => "ci-${{ github.ref }}", "cancel-in-progress" => true }
        )
      }
    ),
    "job verify concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "concurrency-group-literal-smuggle",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-github.ref == 'refs/heads/main' && github.sha || github.ref",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}"
      }
    ),
    "concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "concurrency-group-expression-plus-literal-smuggle",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ github.ref }}-github.ref == 'refs/heads/main' && github.sha || github.ref",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}"
      }
    ),
    "concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "concurrency-group-string-literal-smuggle",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ format('github.ref == ''refs/heads/main'' && github.sha || github.ref', github.ref) }}",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}"
      }
    ),
    "concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "job-concurrency-group-literal-smuggle",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "concurrency" => { "group" => "ci-github.ref == 'refs/heads/main' && github.sha || github.ref", "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}" }
        )
      }
    ),
    "job verify concurrency.group must key refs/heads/main on github.sha"
  ],
  [
    "uppercase-checkout-no-persist",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262" }
          ]
        )
      }
    ),
    "actions/checkout must set persist-credentials: false"
  ],
  [
    "top-level-env-interpolation",
    valid_template_fixture.merge("env" => { "FOO" => "${{ inputs.cmd }}" }),
    "top-level env must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-env-on-uses-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false }, "env" => { "FOO" => "${{ inputs.cmd }}" } }
          ]
        )
      }
    ),
    "env must not interpolate unvalidated ${{ }} expressions on an action (uses:) step"
  ],
  [
    "job-container-literal-image",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "container" => { "image" => "evil/image:latest" }
        )
      }
    ),
    "must not specify container:"
  ],
  [
    "job-container-expression-image",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "container" => { "image" => "${{ inputs.image }}" }
        )
      }
    ),
    "must not specify container:"
  ],
  [
    "job-container-string-form",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "container" => "${{ inputs.container }}"
        )
      }
    ),
    "must not specify container:"
  ],
  [
    "job-services-literal-image",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "services" => { "db" => { "image" => "evil/db:latest" } }
        )
      }
    ),
    "must not specify services:"
  ],
  [
    "checkout-repository-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "repository" => "evil/repo" } }
          ]
        )
      }
    ),
    "must not override checkout repository:"
  ],
  [
    "checkout-repository-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "repository" => "${{ inputs.repo }}" } }
          ]
        )
      }
    ),
    "must not override checkout repository:"
  ],
  [
    "checkout-ref-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ref" => "evil-branch" } }
          ]
        )
      }
    ),
    "must not override checkout ref:"
  ],
  [
    "checkout-repository-ref-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "Repository" => "evil/repo", "REF" => "${{ inputs.ref }}" } }
          ]
        )
      }
    ),
    "must not override checkout repository:"
  ],
  [
    "checkout-path-literal-traversal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "path" => "../sibling-workspace" } }
          ]
        )
      }
    ),
    "must not override checkout path:"
  ],
  [
    "checkout-path-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "path" => "${{ inputs.checkout-path }}" } }
          ]
        )
      }
    ),
    "must not override checkout path:"
  ],
  [
    "checkout-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "token" => "${{ secrets.PAT }}" } }
          ]
        )
      }
    ),
    "must not override checkout token:"
  ],
  [
    "checkout-ssh-key-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh-key" => "${{ secrets.SSH_KEY }}" } }
          ]
        )
      }
    ),
    "must not override checkout ssh-key:"
  ],
  [
    "checkout-path-token-sshkey-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "Path" => "${{ inputs.p }}", "TOKEN" => "pat", "SSH-KEY" => "key" } }
          ]
        )
      }
    ),
    "must not override checkout path:"
  ],
  [
    "step-env-on-uses-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false }, "env" => { "FOO" => "${{ matrix.cmd }}" } }
          ]
        )
      }
    ),
    "env must not interpolate unvalidated ${{ }} expressions on an action (uses:) step"
  ],
  [
    "step-uses-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Bad", "Uses" => "evil/action@v1" }
          ]
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "step-run-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Bad", "Run" => "echo ${{ inputs.cmd }}" }
          ]
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-container-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "Container" => { "image" => "evil/image:latest" }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-services-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "Services" => { "db" => { "image" => "evil/db:latest" } }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-concurrency-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "Concurrency" => { "group" => "ci-${{ github.ref }}", "cancel-in-progress" => true }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "concurrency-subkey-case-variant",
    valid_template_fixture.merge(
      "concurrency" => {
        "group" => "ci-${{ github.repository }}-${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}",
        "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}",
        "Group" => "ci-${{ github.ref }}",
        "Cancel-In-Progress" => true
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-concurrency-subkey-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "concurrency" => {
            "group" => "ci-${{ github.repository }}-${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}",
            "cancel-in-progress" => "${{ github.ref != 'refs/heads/main' }}",
            "GROUP" => "ci-${{ github.ref }}",
            "CANCEL-IN-PROGRESS" => true
          }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-env-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "Env" => { "FOO" => "${{ inputs.cmd }}" }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-uses-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "Uses" => "evil/repo/.github/workflows/ci.yml@main" }
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-steps-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "Steps" => [
            { "name" => "Bad", "run" => "echo pwned" }
          ]
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "top-level-env-case-variant",
    valid_template_fixture.merge("Env" => { "FOO" => "${{ inputs.cmd }}" }),
    "must use canonical lowercase"
  ],
  [
    "step-shell-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "shell" => "${{ inputs.shell }}", "run" => "true" }]
        )
      }
    ),
    "shell must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-shell-interpolation-on-uses",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false }, "shell" => "${{ matrix.shell }}" }]
        )
      }
    ),
    "shell must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-defaults-shell-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "defaults" => { "run" => { "shell" => "${{ inputs.shell }}" } }
        )
      }
    ),
    "shell must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "workflow-defaults-shell-interpolation",
    valid_template_fixture.merge("defaults" => { "run" => { "shell" => "${{ inputs.shell }}" } }),
    "shell must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-wd-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "working-directory" => "${{ matrix.wd }}", "run" => "true" }]
        )
      }
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-wd-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "working-directory" => "${{ inputs.working-directory }}", "run" => "true" }]
        )
      }
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-wd-event-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "working-directory" => "${{ github.event.pull_request.title }}", "run" => "true" }]
        )
      }
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "step-wd-array-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "working-directory" => ["${{ matrix.wd }}"], "run" => "true" }]
        )
      }
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-defaults-wd-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "defaults" => { "run" => { "working-directory" => "${{ matrix.wd }}" } }
        )
      }
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "workflow-defaults-wd-unsanctioned-input",
    valid_template_fixture.merge("defaults" => { "run" => { "working-directory" => "${{ inputs.wd }}" } }),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "workflow-defaults-wd-format-interpolation",
    valid_template_fixture.merge("defaults" => { "run" => { "working-directory" => "${{ format('../../{0}', 'x') }}" } }),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "defaults-run-shell-case-variant",
    valid_template_fixture.merge("defaults" => { "run" => { "Shell" => "${{ inputs.shell }}" } }),
    "must use canonical lowercase"
  ],
  [
    "runs-on-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => { "os" => ["self-hosted"] } },
          "runs-on" => "${{ matrix.os }}"
        )
      }
    ),
    "runs-on must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on" => "${{ inputs.runs-on }}")
      }
    ),
    "runs-on must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-array-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on" => ["${{ matrix.os }}"])
      }
    ),
    "runs-on must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-format-hosted-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on" => "${{ format('ubuntu-{0}', 'latest') }}")
      }
    ),
    "runs-on must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-group-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on-group" => "${{ inputs.runs-on-group }}")
      }
    ),
    "runs-on-group must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-group-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on-group" => "${{ matrix.group }}")
      }
    ),
    "runs-on-group must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-group-fromjson-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on-group" => "${{ fromJSON(inputs.group) }}")
      }
    ),
    "runs-on-group must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-group-partial-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("runs-on-group" => "prefix-${{ inputs.group }}")
      }
    ),
    "runs-on-group must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "runs-on-group-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("Runs-On-Group" => "${{ inputs.group }}")
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "job-if-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "if" => "${{ inputs.skip }}"
        )
      }
    ),
    "must not specify if:"
  ],
  [
    "job-if-bare-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "if" => "inputs.skip"
        )
      }
    ),
    "must not specify if:"
  ],
  [
    "job-if-literal-false",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "if" => false
        )
      }
    ),
    "must not specify if:"
  ],
  [
    "job-environment-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "environment" => "${{ inputs.environment }}"
        )
      }
    ),
    "environment must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-environment-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "environment" => "${{ matrix.env }}"
        )
      }
    ),
    "environment must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-environment-url-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "environment" => { "name" => "production", "url" => "${{ inputs.url }}" }
        )
      }
    ),
    "environment must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-environment-name-interpolation-in-mapping",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "environment" => { "name" => "${{ format('prod-{0}', 'x') }}", "url" => "https://example.invalid" }
        )
      }
    ),
    "environment must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-needs-fromjson-inputs",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "needs" => "${{ fromJSON(inputs.needs) }}"
        )
      }
    ),
    "needs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-needs-inputs-bare",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "needs" => "${{ inputs.needs }}"
        )
      }
    ),
    "needs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-needs-array-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "needs" => ["lint", "${{ matrix.need }}"]
        )
      }
    ),
    "needs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-needs-format-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "needs" => "${{ format('{0}', 'lint') }}"
        )
      }
    ),
    "needs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-secrets-inherit",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => "inherit" }
      }
    ),
    "must not use secrets: inherit"
  ],
  [
    "job-secrets-inherit-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => "Inherit" }
      }
    ),
    "must not use secrets: inherit"
  ],
  [
    "job-secrets-non-mapping-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => "${{ inputs.secrets }}" }
      }
    ),
    "must not use secrets: inherit"
  ],
  [
    "job-secrets-mapping-inputs-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => { "TOKEN" => "${{ inputs.npm-token }}" } }
      }
    ),
    "secrets mapping values must be secrets-context references"
  ],
  [
    "job-secrets-mapping-matrix-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => { "TOKEN" => "${{ matrix.token }}" } }
      }
    ),
    "secrets mapping values must be secrets-context references"
  ],
  [
    "job-secrets-mapping-format-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => { "TOKEN" => "${{ format('{0}', secrets.TOKEN) }}" } }
      }
    ),
    "secrets mapping values must be secrets-context references"
  ],
  [
    "job-secrets-mapping-static-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => { "TOKEN" => "hardcoded-plaintext-token" } }
      }
    ),
    "secrets mapping values must be secrets-context references"
  ],
  [
    "job-secrets-mapping-partial-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "secrets" => { "TOKEN" => "prefix-${{ secrets.TOKEN }}" } }
      }
    ),
    "secrets mapping values must be secrets-context references"
  ],
  [
    "job-outputs-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "${{ secrets.TOKEN }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-outputs-partial-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "prefix-${{ secrets.TOKEN }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-outputs-format-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "${{ format('{0}', secrets.TOKEN) }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-outputs-case-variant-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "${{ Secrets.TOKEN }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-outputs-bracket-secrets-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "${{ secrets['TOKEN'] }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-outputs-github-token-value",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("outputs" => { "token" => "${{ github.token }}" })
      }
    ),
    "must not reference secrets context"
  ],
  [
    "workflow-call-outputs-secrets-value",
    valid_template_fixture.merge(
      "on" => {
        "workflow_call" => {
          "outputs" => { "token" => { "description" => "Published token", "value" => "${{ secrets.TOKEN }}" } }
        }
      }
    ),
    "must not reference secrets context"
  ],
  [
    "workflow-call-outputs-case-variant-value-secrets-value",
    valid_template_fixture.merge(
      "on" => {
        "workflow_call" => {
          "outputs" => { "token" => { "description" => "Published token", "Value" => "${{ secrets.TOKEN }}" } }
        }
      }
    ),
    "must not reference secrets context"
  ],
  [
    "workflow-call-outputs-case-variant-value-static-value",
    valid_template_fixture.merge(
      "on" => {
        "workflow_call" => {
          "outputs" => { "token" => { "description" => "Published token", "Value" => "${{ jobs.verify.outputs.token }}" } }
        }
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "workflow-call-outputs-case-variant-outputs-key-secrets-value",
    valid_template_fixture.merge(
      "on" => {
        "workflow_call" => {
          "Outputs" => { "token" => { "description" => "Published token", "value" => "${{ secrets.TOKEN }}" } }
        }
      }
    ),
    "must not reference secrets context"
  ],
  [
    "job-continue-on-error-true",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "continue-on-error" => true
        )
      }
    ),
    "continue-on-error must be false"
  ],
  [
    "step-continue-on-error-true",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "continue-on-error" => true, "run" => "true" }]
        )
      }
    ),
    "continue-on-error must be false"
  ],
  [
    "step-continue-on-error-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "continue-on-error" => "${{ inputs.mask }}", "run" => "true" }]
        )
      }
    ),
    "continue-on-error must be false"
  ],
  [
    "job-timeout-minutes-huge",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => 35790)
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-zero",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => 0)
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-string",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => "15")
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-float",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => 15.5)
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-other-input",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => "${{ inputs.timeout }}")
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-matrix",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => "${{ matrix.timeout }}")
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "job-timeout-minutes-arithmetic_expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("timeout-minutes" => "${{ inputs.timeout-minutes * 1000 }}")
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "step-timeout-minutes-huge",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "timeout-minutes" => 999, "run" => "true" }]
        )
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "step-timeout-minutes-other-input",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Bad", "timeout-minutes" => "${{ inputs.step-timeout }}", "run" => "true" }]
        )
      }
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "strategy-matrix-fromjson-inputs",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => "${{ fromJSON(inputs.matrix) }}" }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-matrix-inputs-bare",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => "${{ inputs.matrix }}" }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-matrix-dimension-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => { "os" => ["${{ inputs.os }}"] } }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-matrix-include-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => { "include" => [{ "python" => "${{ inputs.python }}" }] } }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-fail-fast-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => { "python" => ["3.11"] }, "fail-fast" => "${{ inputs.fail-fast }}" }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-max-parallel-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => { "python" => ["3.11"] }, "max-parallel" => "${{ inputs.max-parallel }}" }
        )
      }
    ),
    "strategy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "strategy-as-string-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => "${{ inputs.strategy }}"
        )
      }
    ),
    "strategy must be a mapping"
  ],
  [
    "strategy-matrix-as-string-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "matrix" => "python-3.11" }
        )
      }
    ),
    "strategy.matrix must be a mapping"
  ],
  [
    "strategy-subkey-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "strategy" => { "Matrix" => { "python" => ["3.11"] } }
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "cache-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => "${{ inputs.cache-path }}", "key" => "static-key" } }]
        )
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "cache-path-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => "${{ matrix.cache-path }}" } }]
        )
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "cache-path-multiline-unsanctioned-line",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => "${{ runner.temp }}/pip-cache\n${{ inputs.other-path }}" } }]
        )
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-dest-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup pnpm", "uses" => "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", "with" => { "dest" => "${{ inputs.dest }}" } }]
        )
      }
    ),
    "with: dest must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-cache-local-path-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "cache-local-path" => "${{ inputs.cache-local-path }}" } }]
        )
      }
    ),
    "with: cache-local-path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-tool-dir-format-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "tool-dir" => "${{ format('{0}/tools', 'x') }}" } }]
        )
      }
    ),
    "with: tool-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-tool-bin-dir-event-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "tool-bin-dir" => "${{ github.event.pull_request.title }}" } }]
        )
      }
    ),
    "with: tool-bin-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-path-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Path" => "${{ inputs.p }}" } }]
        )
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-dest-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup pnpm", "uses" => "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", "with" => { "DEST" => "${{ inputs.d }}" } }]
        )
      }
    ),
    "with: dest must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-path-array-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => ["${{ inputs.p }}"] } }]
        )
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-working-directory-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "working-directory" => "${{ inputs.wd }}" } }]
        )
      }
    ),
    "with: working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-working-directory-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "working-directory" => "${{ matrix.wd }}" } }]
        )
      }
    ),
    "with: working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-uv-venv-event-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "uv-venv" => "${{ github.event.pull_request.title }}" } }]
        )
      }
    ),
    "with: uv-venv must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-node-version-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "node-version-file" => "${{ inputs.version-file }}" } }]
        )
      }
    ),
    "with: node-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-python-version-file-format-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Python", "uses" => "actions/setup-python@a26af69be951a213d495a4c3e4e0fb9b9ee58f0c", "with" => { "python-version-file" => "${{ format('{0}', 'x') }}" } }]
        )
      }
    ),
    "with: python-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "pnpm-package-json-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup pnpm", "uses" => "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", "with" => { "package_json_file" => "${{ inputs.package-json-file }}" } }]
        )
      }
    ),
    "with: package_json_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-node-registry-url-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "registry-url" => "${{ inputs.registry }}" } }]
        )
      }
    ),
    "with: registry-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-registry-url-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "Registry-URL" => "${{ inputs.r }}" } }]
        )
      }
    ),
    "with: registry-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-working-directory-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "working-directory" => "${{ inputs.wd }}" } }
      }
    ),
    "with: working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-path-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "path" => "${{ matrix.dest }}" } }
      }
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-registry-url-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "Registry-URL" => "${{ inputs.registry }}" } }
      }
    ),
    "with: registry-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-context-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "context" => "${{ inputs.build-context }}" } }]
        )
      }
    ),
    "with: context must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-dockerfile-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "dockerfile" => "${{ matrix.dockerfile }}" } }]
        )
      }
    ),
    "with: dockerfile must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-cache-to-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cache-to" => "type=local,dest=${{ inputs.cache-dest }}" } }]
        )
      }
    ),
    "with: cache-to must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-cache-from-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Cache-From" => "${{ inputs.cache-src }}" } }]
        )
      }
    ),
    "with: cache-from must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-dockerfile-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "dockerfile" => "${{ inputs.dockerfile }}" } }
      }
    ),
    "with: dockerfile must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "file" => "${{ inputs.dockerfile }}" } }]
        )
      }
    ),
    "with: file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "File" => "${{ matrix.dockerfile }}" } }]
        )
      }
    ),
    "with: file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-outputs-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "outputs" => "type=local,dest=${{ inputs.build-out }}" } }]
        )
      }
    ),
    "with: outputs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-secret-files-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "secret-files" => "npmrc=${{ matrix.secret-file }}" } }]
        )
      }
    ),
    "with: secret-files must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "docker-login-registry-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker login", "uses" => "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry" => "${{ inputs.registry }}", "username" => "ci" } }]
        )
      }
    ),
    "with: registry must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "file" => "${{ inputs.dockerfile }}" } }
      }
    ),
    "with: file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-tags-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tags" => "${{ inputs.tags }}" } }]
        )
      }
    ),
    "with: tags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-tags-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Tags" => "${{ matrix.tag }}" } }]
        )
      }
    ),
    "with: tags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-build-args-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "build-args" => "FOO=${{ matrix.build-arg }}" } }]
        )
      }
    ),
    "with: build-args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-build-contexts-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "build-contexts" => "app=${{ inputs.build-context }}" } }]
        )
      }
    ),
    "with: build-contexts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-secrets-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "secrets" => "npm=${{ inputs.npm-secret }}" } }]
        )
      }
    ),
    "must not specify credential-material with: secrets:"
  ],
  [
    "build-push-secret-envs-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "secret-envs" => "${{ matrix.secret-env }}" } }]
        )
      }
    ),
    "must not specify credential-material with: secret-envs:"
  ],
  [
    "build-push-ssh-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ssh" => "default=${{ inputs.ssh-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: ssh:"
  ],
  [
    "setup-go-version-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Go", "uses" => "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "go-version-file" => "${{ inputs.go-version-file }}" } }]
        )
      }
    ),
    "with: go-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-go-version-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Go", "uses" => "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Go-Version-File" => "${{ matrix.go-version-file }}" } }]
        )
      }
    ),
    "with: go-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-java-jdkfile-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "jdkfile" => "${{ inputs.jdkfile }}" } }]
        )
      }
    ),
    "with: jdkfile must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-dotnet-global-json-file-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup .NET", "uses" => "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "global-json-file" => "${{ matrix.global-json-file }}" } }]
        )
      }
    ),
    "with: global-json-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "metadata-images-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Metadata", "uses" => "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "images" => "${{ inputs.images }}" } }]
        )
      }
    ),
    "with: images must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "metadata-bake-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Metadata", "uses" => "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "bake-file" => "${{ inputs.bake-file }}" } }]
        )
      }
    ),
    "with: bake-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-endpoint-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "endpoint" => "${{ inputs.endpoint }}" } }]
        )
      }
    ),
    "with: endpoint must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-node-package-json-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "package-json-file" => "${{ inputs.package-json-file }}" } }]
        )
      }
    ),
    "with: package-json-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-node-package-json-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "Package-JSON-File" => "${{ inputs.pkg }}" } }]
        )
      }
    ),
    "with: package-json-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "pnpm-cache-local-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup pnpm", "uses" => "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", "with" => { "cache_local_path" => "${{ inputs.pnpm-cache }}" } }]
        )
      }
    ),
    "with: cache_local_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-uv-version-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install uv", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "version-file" => "${{ inputs.version-file }}" } }]
        )
      }
    ),
    "with: version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-java-settings-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "settings-path" => "${{ inputs.settings-path }}" } }]
        )
      }
    ),
    "with: settings-path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-dotnet-cache-directory-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup .NET", "uses" => "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cache-directory" => "${{ inputs.cache-directory }}" } }]
        )
      }
    ),
    "with: cache-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-dotnet-source-url-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup .NET", "uses" => "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "source-url" => "${{ inputs.source-url }}" } }]
        )
      }
    ),
    "with: source-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "app-token-github-api-url-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github-api-url" => "${{ inputs.api-url }}" } }]
        )
      }
    ),
    "with: github-api-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "gh-release-files-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "files" => "${{ inputs.release-files }}" } }]
        )
      }
    ),
    "with: files must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-sarif-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "sarif_file" => "${{ inputs.sarif-file }}" } }]
        )
      }
    ),
    "with: sarif_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-sarif-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SARIF_FILE" => "${{ matrix.sarif }}" } }]
        )
      }
    ),
    "with: sarif_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-sarif-file-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "sarif-file" => "${{ inputs.sarif-file }}" } }]
        )
      }
    ),
    "with: sarif-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-sarif-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "sarif_file" => "${{ inputs.sarif-file }}" } }
      }
    ),
    "with: sarif_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-analyze-upload-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "upload" => "${{ inputs.upload }}" } }]
        )
      }
    ),
    "with: upload must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-analyze-category-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "category" => "${{ matrix.category }}" } }]
        )
      }
    ),
    "with: category must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-analyze-category-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "CATEGORY" => "${{ inputs.category }}" } }]
        )
      }
    ),
    "with: category must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-sarif-checkout-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "checkout_path" => "${{ inputs.checkout-path }}" } }]
        )
      }
    ),
    "with: checkout_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-codeql-category-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "category" => "${{ inputs.category }}" } }
      }
    ),
    "with: category must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-release-asset-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "asset_path" => "${{ inputs.asset-path }}" } }]
        )
      }
    ),
    "with: asset_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "download-artifact-name-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Download artifact", "uses" => "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "name" => "${{ inputs.artifact-name }}" } }]
        )
      }
    ),
    "with: name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "download-artifact-pattern-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Download artifact", "uses" => "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "pattern" => "${{ inputs.artifact-pattern }}" } }]
        )
      }
    ),
    "with: pattern must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "download-artifact-repository-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Download artifact", "uses" => "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "repository" => "${{ inputs.artifact-repository }}" } }]
        )
      }
    ),
    "with: repository must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "download-artifact-run-id-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Download artifact", "uses" => "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "run-id" => "${{ inputs.artifact-run-id }}" } }]
        )
      }
    ),
    "with: run-id must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-tags-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "tags" => "${{ inputs.tags }}" } }
      }
    ),
    "with: tags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-secrets-credential",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "secrets" => "npm=${{ inputs.npm-secret }}" } }
      }
    ),
    "must not specify credential-material with: secrets:"
  ],
  [
    "job-with-go-version-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "go-version-file" => "${{ inputs.go-version-file }}" } }
      }
    ),
    "with: go-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-images-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "images" => "${{ inputs.images }}" } }
      }
    ),
    "with: images must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-cache-local-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "cache_local_path" => "${{ inputs.pnpm-cache }}" } }
      }
    ),
    "with: cache_local_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "checkout-ssh-known-hosts-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh-known-hosts" => "evil.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" } }
          ]
        )
      }
    ),
    "must not override checkout ssh-known-hosts:"
  ],
  [
    "checkout-github-server-url-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "github-server-url" => "${{ inputs.server-url }}" } }
          ]
        )
      }
    ),
    "must not override checkout github-server-url:"
  ],
  [
    "checkout-ssh-known-hosts-server-url-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "SSH-KNOWN-HOSTS" => "evil.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ", "GitHub-Server-URL" => "${{ inputs.server-url }}" } }
          ]
        )
      }
    ),
    "must not override checkout ssh-known-hosts:"
  ],
  [
    "setup-node-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "token" => "${{ inputs.npm-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "setup-node-token-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "token" => "hardcoded-token" } }]
        )
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "github-script-github-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github-token" => "${{ inputs.tok }}" } }]
        )
      }
    ),
    "must not specify credential-material with: github-token:"
  ],
  [
    "docker-login-password-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker login", "uses" => "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "username" => "ci", "password" => "${{ inputs.docker-pw }}" } }]
        )
      }
    ),
    "must not specify credential-material with: password:"
  ],
  [
    "setup-node-token-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "TOKEN" => "${{ inputs.npm-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "github-script-script-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "${{ inputs.script }}" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-script-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "${{ matrix.script }}" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-script-partial-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "await github.rest.issues.create({ owner: context.repo.owner, repo: context.repo.repo, title: '${{ inputs.issue-title }}' });" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-script-format-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "${{ format('console.log(\"{0}\")', inputs.cmd) }}" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-script-block-scalar-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "console.log('start');\nconsole.log('${{ github.event.issue.title }}');\n" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-script-key-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Script" => "${{ inputs.script }}" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "github-script-uses-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Script", "uses" => "Actions/GitHub-Script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SCRIPT" => "${{ inputs.script }}" } }]
        )
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-script-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "script" => "${{ inputs.script }}" } }
      }
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-credential-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "token" => "${{ inputs.npm-token }}" } }
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "job-with-credential-token-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "token" => "hardcoded-token" } }
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "job-with-credential-github-token",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "github-token" => "${{ secrets.GITHUB_TOKEN }}" } }
      }
    ),
    "must not specify credential-material with: github-token:"
  ],
  [
    "job-with-credential-password",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "password" => "${{ inputs.docker-pw }}" } }
      }
    ),
    "must not specify credential-material with: password:"
  ],
  [
    "job-with-credential-ssh-key",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "ssh-key" => "${{ inputs.ssh-key }}" } }
      }
    ),
    "must not specify credential-material with: ssh-key:"
  ],
  [
    "job-with-credential-ssh-known-hosts",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "ssh-known-hosts" => "evil.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" } }
      }
    ),
    "must not specify credential-material with: ssh-known-hosts:"
  ],
  [
    "job-with-credential-key-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "TOKEN" => "${{ inputs.npm-token }}" } }
      }
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "gcp-auth-credentials-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "GCP auth", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "credentials" => "${{ inputs.gcp-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: credentials:"
  ],
  [
    "gcp-auth-access-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "GCP auth", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "access-token" => "${{ inputs.workload-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: access-token:"
  ],
  [
    "snyk-api-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Snyk", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "api-key" => "${{ inputs.snyk-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: api-key:"
  ],
  [
    "azure-client-secret-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "client-secret" => "hardcoded-secret" } }]
        )
      }
    ),
    "must not specify credential-material with: client-secret:"
  ],
  [
    "aws-access-key-id-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "aws-access-key-id" => "${{ inputs.aws-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: aws-access-key-id:"
  ],
  [
    "aws-secret-access-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "aws-secret-access-key" => "${{ inputs.aws-secret }}" } }]
        )
      }
    ),
    "must not specify credential-material with: aws-secret-access-key:"
  ],
  [
    "aws-session-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "aws-session-token" => "${{ inputs.aws-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: aws-session-token:"
  ],
  [
    "ssh-agent-ssh-private-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SSH agent", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ssh-private-key" => "${{ inputs.ssh-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: ssh-private-key:"
  ],
  [
    "ssh-private-key-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SSH agent", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SSH-PRIVATE-KEY" => "${{ inputs.ssh-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: ssh-private-key:"
  ],
  [
    "private-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Deploy", "uses" => "some/ssh-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "private-key" => "${{ inputs.deploy-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: private-key:"
  ],
  [
    "job-with-credential-credentials",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "credentials" => "${{ inputs.gcp-key }}" } }
      }
    ),
    "must not specify credential-material with: credentials:"
  ],
  [
    "job-with-credential-aws-secret-access-key",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "aws-secret-access-key" => "${{ inputs.aws-secret }}" } }
      }
    ),
    "must not specify credential-material with: aws-secret-access-key:"
  ],
  [
    "setup-java-gpg-private-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "gpg-private-key" => "${{ inputs.gpg-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: gpg-private-key:"
  ],
  [
    "setup-java-gpg-passphrase-literal",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "gpg-passphrase" => "hardcoded-passphrase" } }]
        )
      }
    ),
    "must not specify credential-material with: gpg-passphrase:"
  ],
  [
    "setup-java-server-password-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "server-username" => "ci", "server-password" => "${{ inputs.maven-pw }}" } }]
        )
      }
    ),
    "must not specify credential-material with: server-password:"
  ],
  [
    "google-auth-credentials-json-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "credentials_json" => "${{ inputs.gcp-credentials }}" } }]
        )
      }
    ),
    "must not specify credential-material with: credentials_json:"
  ],
  [
    "azure-login-creds-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "creds" => "${{ inputs.azure-creds }}" } }]
        )
      }
    ),
    "must not specify credential-material with: creds:"
  ],
  [
    "setup-java-gpg-private-key-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "GPG-PRIVATE-KEY" => "${{ matrix.gpg-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: gpg-private-key:"
  ],
  [
    "job-with-credential-credentials-json",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "credentials_json" => "${{ inputs.gcp-credentials }}" } }
      }
    ),
    "must not specify credential-material with: credentials_json:"
  ],
  [
    "job-with-credential-gpg-private-key",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "gpg-private-key" => "${{ inputs.gpg-key }}" } }
      }
    ),
    "must not specify credential-material with: gpg-private-key:"
  ],
  [
    "aws-role-to-assume-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "role-to-assume" => "${{ inputs.role-arn }}" } }]
        )
      }
    ),
    "must not specify credential-material with: role-to-assume:"
  ],
  [
    "aws-role-to-assume-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "role-to-assume" => "arn:aws:iam::123456789012:role/deploy" } }]
        )
      }
    ),
    "must not specify credential-material with: role-to-assume:"
  ],
  [
    "aws-audience-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "audience" => "${{ inputs.sts-audience }}" } }]
        )
      }
    ),
    "must not specify credential-material with: audience:"
  ],
  [
    "google-workload-identity-provider-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "workload_identity_provider" => "${{ inputs.wif-provider }}" } }]
        )
      }
    ),
    "must not specify credential-material with: workload_identity_provider:"
  ],
  [
    "google-service-account-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "service_account" => "${{ inputs.gcp-service-account }}" } }]
        )
      }
    ),
    "must not specify credential-material with: service_account:"
  ],
  [
    "google-service-account-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SERVICE_ACCOUNT" => "${{ matrix.gcp-service-account }}" } }]
        )
      }
    ),
    "must not specify credential-material with: service_account:"
  ],
  [
    "job-with-credential-role-to-assume",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "role-to-assume" => "${{ inputs.role-arn }}" } }
      }
    ),
    "must not specify credential-material with: role-to-assume:"
  ],
  [
    "azure-tenant-id-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tenant-id" => "${{ inputs.tenant-id }}" } }]
        )
      }
    ),
    "must not specify credential-material with: tenant-id:"
  ],
  [
    "azure-client-id-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "client-id" => "11111111-1111-1111-1111-111111111111" } }]
        )
      }
    ),
    "must not specify credential-material with: client-id:"
  ],
  [
    "azure-subscription-id-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "subscription-id" => "${{ inputs.subscription-id }}" } }]
        )
      }
    ),
    "must not specify credential-material with: subscription-id:"
  ],
  [
    "azure-tenant-id-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "TENANT-ID" => "${{ matrix.tenant-id }}" } }]
        )
      }
    ),
    "must not specify credential-material with: tenant-id:"
  ],
  [
    "aws-inline-session-policy-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "inline-session-policy" => "${{ inputs.session-policy }}" } }]
        )
      }
    ),
    "must not specify credential-material with: inline-session-policy:"
  ],
  [
    "aws-managed-policy-arns-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "managed-policy-arns" => "arn:aws:iam::aws:policy/AdministratorAccess" } }]
        )
      }
    ),
    "must not specify credential-material with: managed-policy-arns:"
  ],
  [
    "github-app-app-id-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "app-id" => "${{ inputs.app-id }}" } }]
        )
      }
    ),
    "must not specify credential-material with: app-id:"
  ],
  [
    "job-with-credential-tenant-id",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "tenant-id" => "${{ inputs.tenant-id }}" } }
      }
    ),
    "must not specify credential-material with: tenant-id:"
  ],
  [
    "aws-managed-session-policies-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "managed-session-policies" => "${{ inputs.policy-arns }}" } }]
        )
      }
    ),
    "must not specify credential-material with: managed-session-policies:"
  ],
  [
    "aws-managed-session-policies-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "MANAGED-SESSION-POLICIES" => "arn:aws:iam::aws:policy/AdministratorAccess" } }]
        )
      }
    ),
    "must not specify credential-material with: managed-session-policies:"
  ],
  [
    "gcp-delegates-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "delegates" => "${{ inputs.delegates }}" } }]
        )
      }
    ),
    "must not specify credential-material with: delegates:"
  ],
  [
    "gcp-access-token-scopes-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "access_token_scopes" => "https://www.googleapis.com/auth/cloud-platform" } }]
        )
      }
    ),
    "must not specify credential-material with: access_token_scopes:"
  ],
  [
    "gcp-access-token-subject-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "access_token_subject" => "${{ inputs.subject }}" } }]
        )
      }
    ),
    "must not specify credential-material with: access_token_subject:"
  ],
  [
    "gcp-id-token-audience-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "id_token_audience" => "${{ inputs.aud }}" } }]
        )
      }
    ),
    "must not specify credential-material with: id_token_audience:"
  ],
  [
    "azure-auth-type-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "auth-type" => "${{ inputs.auth-type }}" } }]
        )
      }
    ),
    "must not specify credential-material with: auth-type:"
  ],
  [
    "app-token-repositories-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "repositories" => "${{ inputs.repos }}" } }]
        )
      }
    ),
    "must not specify credential-material with: repositories:"
  ],
  [
    "app-token-enterprise-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "enterprise" => "evil-enterprise" } }]
        )
      }
    ),
    "must not specify credential-material with: enterprise:"
  ],
  [
    "app-token-permission-contents-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "permission-contents" => "write" } }]
        )
      }
    ),
    "must not specify credential-material with: permission-contents:"
  ],
  [
    "app-token-permission-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "PERMISSION-ORGANIZATION-ADMINISTRATION" => "write" } }]
        )
      }
    ),
    "must not specify credential-material with: permission-organization-administration:"
  ],
  [
    "docker-registry-auth-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker login", "uses" => "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-auth" => "${{ inputs.registry-auth }}" } }]
        )
      }
    ),
    "must not specify credential-material with: registry-auth:"
  ],
  [
    "docker-scope-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker login", "uses" => "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "scope" => "${{ inputs.scope }}" } }]
        )
      }
    ),
    "must not specify credential-material with: scope:"
  ],
  [
    "job-with-credential-managed-session-policies",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "managed-session-policies" => "${{ inputs.policy-arns }}" } }
      }
    ),
    "must not specify credential-material with: managed-session-policies:"
  ],
  [
    "job-with-credential-permission-contents",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "permission-contents" => "write" } }
      }
    ),
    "must not specify credential-material with: permission-contents:"
  ],
  [
    "step-args-static-override",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "args" => "--evil-flag" }]
        )
      }
    ),
    "must not specify args: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "step-entrypoint-static-override",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "entrypoint" => "/evil/entrypoint" }]
        )
      }
    ),
    "must not specify entrypoint: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "step-args-expression-override",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "args" => "${{ inputs.args }}" }]
        )
      }
    ),
    "must not specify args: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "step-entrypoint-expression-override",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "entrypoint" => "${{ matrix.entrypoint }}" }]
        )
      }
    ),
    "must not specify entrypoint: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "step-args-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "Args" => "--evil-flag" }]
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "step-entrypoint-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "ENTRYPOINT" => "/evil/entrypoint" }]
        )
      }
    ),
    "must use canonical lowercase"
  ],
  [
    "local-job-uses-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "./${{ inputs.wf }}" }
      }
    ),
    "must pin uses to 40-hex SHA"
  ],
  [
    "local-job-uses-interpolated-suffix",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "./.github/workflows/${{ inputs.wf }}.yml" }
      }
    ),
    "must pin uses to 40-hex SHA"
  ],
  [
    "gh-release-body-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body_path" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "create-comment-body-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body-path" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body-path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "gh-release-tag-name-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tag_name" => "${{ matrix.release-tag }}" } }]
        )
      }
    ),
    "with: tag_name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "gh-release-target-commitish-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target_commitish" => "${{ inputs.target }}" } }]
        )
      }
    ),
    "with: target_commitish must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "create-comment-issue-number-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "issue-number" => "${{ inputs.issue }}" } }]
        )
      }
    ),
    "with: issue-number must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-release-asset-upload-url-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "upload_url" => "${{ inputs.upload-url }}" } }]
        )
      }
    ),
    "with: upload_url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-builder-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "builder" => "${{ inputs.builder }}" } }]
        )
      }
    ),
    "with: builder must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-platforms-format-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "platforms" => "${{ format('{0},linux/amd64', inputs.platform) }}" } }]
        )
      }
    ),
    "with: platforms must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-body-path-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Body_Path" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "action-with-tag-name-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "TAG_NAME" => "${{ inputs.release-tag }}" } }]
        )
      }
    ),
    "with: tag_name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-body-path-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "body_path" => "${{ inputs.notes-file }}" } }
      }
    ),
    "with: body_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-upload-url-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "upload_url" => "${{ inputs.upload-url }}" } }
      }
    ),
    "with: upload_url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-go-download-base-url-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Go", "uses" => "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "go-download-base-url" => "${{ inputs.go-mirror }}" } }]
        )
      }
    ),
    "with: go-download-base-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "cosign-install-dir-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "install-dir" => "${{ inputs.install-dir }}" } }]
        )
      }
    ),
    "with: install-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-target-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target" => "${{ inputs.build-stage }}" } }]
        )
      }
    ),
    "with: target must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-network-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "network" => "${{ inputs.build-network }}" } }]
        )
      }
    ),
    "with: network must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "buildx-driver-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Set up Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "driver" => "${{ inputs.builder-driver }}" } }]
        )
      }
    ),
    "with: driver must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "metadata-flavor-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Metadata", "uses" => "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "flavor" => "${{ inputs.tag-flavor }}" } }]
        )
      }
    ),
    "with: flavor must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "create-pr-branch-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "branch" => "${{ inputs.pr-branch }}" } }]
        )
      }
    ),
    "with: branch must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "create-pr-base-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "base" => "${{ inputs.pr-base }}" } }]
        )
      }
    ),
    "with: base must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "comment-id-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "comment-id" => "${{ inputs.comment-id }}" } }]
        )
      }
    ),
    "with: comment-id must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "asset-name-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ASSET_NAME" => "${{ inputs.asset-name }}" } }]
        )
      }
    ),
    "with: asset_name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "attest-subject-name-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Attest", "uses" => "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "subject-name" => "${{ inputs.subject }}" } }]
        )
      }
    ),
    "with: subject-name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "attest-subject-digest-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Attest", "uses" => "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "subject-digest" => "${{ inputs.digest }}" } }]
        )
      }
    ),
    "with: subject-digest must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-image-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "image" => "${{ inputs.scan-image }}" } }]
        )
      }
    ),
    "with: image must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-output-file-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-file" => "${{ inputs.report-file }}" } }]
        )
      }
    ),
    "with: output-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-config-file-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Init CodeQL", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "config-file" => "${{ inputs.codeql-config }}" } }]
        )
      }
    ),
    "with: config-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-db-location-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Init CodeQL", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "db-location" => "${{ inputs.db-location }}" } }]
        )
      }
    ),
    "with: db-location must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "aws-http-proxy-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "http-proxy" => "${{ inputs.proxy }}" } }]
        )
      }
    ),
    "with: http-proxy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-target-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "target" => "${{ inputs.build-stage }}" } }
      }
    ),
    "with: target must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-branch-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "branch" => "${{ inputs.pr-branch }}" } }
      }
    ),
    "with: branch must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-image-ref-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "image-ref" => "${{ inputs.scan-image }}" } }]
        )
      }
    ),
    "with: image-ref must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-scan-ref-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "scan-ref" => "${{ matrix.scan-target }}" } }]
        )
      }
    ),
    "with: scan-ref must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-cache-dir-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cache-dir" => "${{ inputs.trivy-cache-dir }}" } }]
        )
      }
    ),
    "with: cache-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-docker-host-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "docker-host" => "${{ inputs.docker-host }}" } }]
        )
      }
    ),
    "with: docker-host must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-sbom-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "sbom" => "${{ inputs.sbom-file }}" } }]
        )
      }
    ),
    "with: sbom must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-vex-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "vex" => "${{ inputs.vex-file }}" } }]
        )
      }
    ),
    "with: vex must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-config-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "config" => "${{ inputs.grype-config }}" } }]
        )
      }
    ),
    "with: config must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-image-ref-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "IMAGE-REF" => "${{ inputs.scan-image }}" } }]
        )
      }
    ),
    "with: image-ref must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-image-ref-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "image-ref" => "${{ inputs.scan-image }}" } }
      }
    ),
    "with: image-ref must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-cache-dir-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "cache-dir" => "${{ inputs.trivy-cache-dir }}" } }
      }
    ),
    "with: cache-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-output-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output" => "${{ inputs.report-file }}" } }]
        )
      }
    ),
    "with: output must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-template-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "template" => "${{ matrix.template }}" } }]
        )
      }
    ),
    "with: template must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-trivy-config-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "trivy-config" => "${{ inputs.trivy-config }}" } }]
        )
      }
    ),
    "with: trivy-config must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-input-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "input" => "${{ inputs.tarball }}" } }]
        )
      }
    ),
    "with: input must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-tf-vars-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tf-vars" => "${{ inputs.tfvars }}" } }]
        )
      }
    ),
    "with: tf-vars must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-trivyignores-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "trivyignores" => "${{ inputs.ignores }}" } }]
        )
      }
    ),
    "with: trivyignores must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-ignore-policy-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ignore-policy" => "${{ inputs.rego-policy }}" } }]
        )
      }
    ),
    "with: ignore-policy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-dirs-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-dirs" => "${{ inputs.skip-dirs }}" } }]
        )
      }
    ),
    "with: skip-dirs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-files-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SKIP-FILES" => "${{ inputs.skip-files }}" } }]
        )
      }
    ),
    "with: skip-files must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "sbom-artifact-name-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "artifact-name" => "${{ inputs.artifact-name }}" } }]
        )
      }
    ),
    "with: artifact-name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-severity-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "severity" => "${{ inputs.severity }}" } }]
        )
      }
    ),
    "with: severity must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-exit-code-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "exit-code" => "${{ matrix.exit-code }}" } }]
        )
      }
    ),
    "with: exit-code must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-severity-cutoff-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "severity-cutoff" => "${{ inputs.severity-cutoff }}" } }]
        )
      }
    ),
    "with: severity-cutoff must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-fail-build-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "fail-build" => "${{ inputs.fail-build }}" } }]
        )
      }
    ),
    "with: fail-build must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-fail-build-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "FAIL-BUILD" => "${{ inputs.fail-build }}" } }]
        )
      }
    ),
    "with: fail-build must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-severity-threshold-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "severity-threshold" => "${{ inputs.severity-threshold }}" } }]
        )
      }
    ),
    "with: severity-threshold must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-severity-threshold-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "severity_threshold" => "${{ inputs.severity-threshold }}" } }]
        )
      }
    ),
    "with: severity_threshold must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-fail-on-issues-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "fail-on-issues" => "${{ matrix.fail-on-issues }}" } }]
        )
      }
    ),
    "with: fail-on-issues must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-fail-on-issues-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "FAIL-ON-ISSUES" => "${{ inputs.fail-on-issues }}" } }]
        )
      }
    ),
    "with: fail-on-issues must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-severity-threshold-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "severity-threshold" => "${{ inputs.severity-threshold }}" } }
      }
    ),
    "with: severity-threshold must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "scorecard-results-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "results_file" => "${{ inputs.results-file }}" } }]
        )
      }
    ),
    "with: results_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "scorecard-results-file-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "results-file" => "${{ matrix.results-file }}" } }]
        )
      }
    ),
    "with: results-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "scorecard-results-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "RESULTS_FILE" => "${{ inputs.results-file }}" } }]
        )
      }
    ),
    "with: results_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-results-file-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "results_file" => "${{ inputs.results-file }}" } }
      }
    ),
    "with: results_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-severity-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "severity" => "${{ inputs.severity }}" } }
      }
    ),
    "with: severity must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-scan-type-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "scan-type" => "${{ inputs.scan-type }}" } }]
        )
      }
    ),
    "with: scan-type must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-scanners-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "scanners" => "${{ inputs.scanners }}" } }]
        )
      }
    ),
    "with: scanners must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-security-checks-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "security-checks" => "${{ inputs.security-checks }}" } }]
        )
      }
    ),
    "with: security-checks must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-vuln-type-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "vuln-type" => "${{ matrix.vuln-type }}" } }]
        )
      }
    ),
    "with: vuln-type must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-ignore-unfixed-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ignore-unfixed" => "${{ inputs.ignore-unfixed }}" } }]
        )
      }
    ),
    "with: ignore-unfixed must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-format-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "format" => "${{ inputs.format }}" } }]
        )
      }
    ),
    "with: format must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-limit-severities-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "limit-severities-for-sarif" => "${{ inputs.limit-severities-for-sarif }}" } }]
        )
      }
    ),
    "with: limit-severities-for-sarif must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-setup-trivy-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-setup-trivy" => "${{ inputs.skip-setup-trivy }}" } }]
        )
      }
    ),
    "with: skip-setup-trivy must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-tools-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tools" => "${{ inputs.tools }}" } }]
        )
      }
    ),
    "with: tools must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-languages-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "languages" => "${{ matrix.language }}" } }]
        )
      }
    ),
    "with: languages must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-queries-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "queries" => "${{ inputs.queries }}" } }]
        )
      }
    ),
    "with: queries must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-quality-queries-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "quality-queries" => "${{ inputs.quality-queries }}" } }]
        )
      }
    ),
    "with: quality-queries must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-packs-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "packs" => "${{ inputs.packs }}" } }]
        )
      }
    ),
    "with: packs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-registries-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registries" => "${{ inputs.registries }}" } }]
        )
      }
    ),
    "with: registries must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-build-mode-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "build-mode" => "${{ inputs.build-mode }}" } }]
        )
      }
    ),
    "with: build-mode must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-analysis-kinds-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "analysis-kinds" => "${{ inputs.analysis-kinds }}" } }]
        )
      }
    ),
    "with: analysis-kinds must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-source-root-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "source-root" => "${{ inputs.source-root }}" } }]
        )
      }
    ),
    "with: source-root must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-languages-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "LANGUAGES" => "${{ inputs.languages }}" } }]
        )
      }
    ),
    "with: languages must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-languages-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "languages" => "${{ inputs.languages }}" } }
      }
    ),
    "with: languages must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-auto-config-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "auto-config" => "${{ inputs.auto-config }}" } }]
        )
      }
    ),
    "with: auto-config must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-build-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "build" => "${{ inputs.build }}" } }]
        )
      }
    ),
    "with: build must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-test-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "test" => "${{ matrix.run-tests }}" } }]
        )
      }
    ),
    "with: test must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-lint-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "lint" => "${{ inputs.lint }}" } }]
        )
      }
    ),
    "with: lint must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-mk-all-check-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "mk_all-check" => "${{ inputs.mk_all-check }}" } }]
        )
      }
    ),
    "with: mk_all-check must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-leanchecker-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "leanchecker" => "${{ inputs.leanchecker }}" } }]
        )
      }
    ),
    "with: leanchecker must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-nanoda-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "nanoda" => "${{ inputs.nanoda }}" } }]
        )
      }
    ),
    "with: nanoda must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-axiom-audit-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "axiom-audit" => "${{ inputs.axiom-audit }}" } }]
        )
      }
    ),
    "with: axiom-audit must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-mk-all-args-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "mk_all-args" => "${{ inputs.mk_all-args }}" } }]
        )
      }
    ),
    "with: mk_all-args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-test-args-matrix-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "test-args" => "${{ matrix.test-args }}" } }]
        )
      }
    ),
    "with: test-args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-lint-args-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "lint-args" => "${{ inputs.lint-args }}" } }]
        )
      }
    ),
    "with: lint-args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-leanchecker-args-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "leanchecker-args" => "${{ inputs.leanchecker-args }}" } }]
        )
      }
    ),
    "with: leanchecker-args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-nanoda-allow-sorry-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "nanoda-allow-sorry" => "${{ inputs.nanoda-allow-sorry }}" } }]
        )
      }
    ),
    "with: nanoda-allow-sorry must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-axiom-audit-allow-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "axiom-audit-allow" => "${{ inputs.axiom-audit-allow }}" } }]
        )
      }
    ),
    "with: axiom-audit-allow must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-axiom-audit-root-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "axiom-audit-root" => "${{ inputs.axiom-audit-root }}" } }]
        )
      }
    ),
    "with: axiom-audit-root must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-lake-package-directory-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "lake-package-directory" => "${{ inputs.lake-package-directory }}" } }]
        )
      }
    ),
    "with: lake-package-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "lean-action-build-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "BUILD" => "${{ inputs.build }}" } }]
        )
      }
    ),
    "with: build must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-build-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "build" => "${{ inputs.build }}" } }
      }
    ),
    "with: build must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-output-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "output" => "${{ inputs.report-file }}" } }
      }
    ),
    "with: output must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-template-inputs-interpolation",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "template" => "${{ inputs.template }}" } }
      }
    ),
    "with: template must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-github-pat-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github-pat" => "${{ inputs.pat }}" } }]
        )
      }
    ),
    "must not specify credential-material with: github-pat:"
  ],
  [
    "trivy-token-setup-trivy-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "token-setup-trivy" => "ghp_hardcoded" } }]
        )
      }
    ),
    "must not specify credential-material with: token-setup-trivy:"
  ],
  [
    "sbom-registry-password-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-password" => "${{ inputs.registry-password }}" } }]
        )
      }
    ),
    "must not specify credential-material with: registry-password:"
  ],
  [
    "sbom-registry-password-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "REGISTRY-PASSWORD" => "hunter2" } }]
        )
      }
    ),
    "must not specify credential-material with: registry-password:"
  ],
  [
    "job-with-github-pat-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "github-pat" => "${{ inputs.pat }}" } }
      }
    ),
    "must not specify credential-material with: github-pat:"
  ],
  [
    "app-token-private-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "app-private-key" => "${{ inputs.app-private-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: app-private-key:"
  ],
  [
    "app-token-private-key-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "app-private-key" => "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBg" } }]
        )
      }
    ),
    "must not specify credential-material with: app-private-key:"
  ],
  [
    "app-token-private-key-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "APP-PRIVATE-KEY" => "${{ inputs.app-private-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: app-private-key:"
  ],
  [
    "job-with-app-private-key-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "app-private-key" => "${{ inputs.app-private-key }}" } }
      }
    ),
    "must not specify credential-material with: app-private-key:"
  ],
  [
    "release-asset-github-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github_token" => "${{ inputs.github-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: github_token:"
  ],
  [
    "release-asset-github-token-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github_token" => "ghp_hardcoded" } }]
        )
      }
    ),
    "must not specify credential-material with: github_token:"
  ],
  [
    "release-asset-github-token-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "GITHUB_TOKEN" => "${{ inputs.github-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: github_token:"
  ],
  [
    "job-with-github-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "github_token" => "${{ inputs.github-token }}" } }
      }
    ),
    "must not specify credential-material with: github_token:"
  ],
  [
    "pr-branch-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "branch-token" => "${{ inputs.branch-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: branch-token:"
  ],
  [
    "pr-branch-token-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "branch-token" => "ghp_hardcoded" } }]
        )
      }
    ),
    "must not specify credential-material with: branch-token:"
  ],
  [
    "pr-branch-token-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "BRANCH-TOKEN" => "${{ inputs.branch-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: branch-token:"
  ],
  [
    "job-with-branch-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "branch-token" => "${{ inputs.branch-token }}" } }
      }
    ),
    "must not specify credential-material with: branch-token:"
  ],
  [
    "anchore-registry-credentials-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-credentials" => "${{ inputs.registry-credentials }}" } }]
        )
      }
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "anchore-registry-credentials-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-credentials" => '{"registry.example.com":{"username":"robot","password":"hunter2","token":"tok"}}' } }]
        )
      }
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "anchore-registry-credentials-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "REGISTRY-CREDENTIALS" => "${{ inputs.registry-credentials }}" } }]
        )
      }
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "sbom-registry-credentials-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry_credentials" => "${{ matrix.registry-credentials }}" } }]
        )
      }
    ),
    "must not specify credential-material with: registry_credentials:"
  ],
  [
    "job-with-registry-credentials-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "registry-credentials" => "${{ inputs.registry-credentials }}" } }
      }
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "scorecard-repo-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "repo_token" => "${{ inputs.repo-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: repo_token:"
  ],
  [
    "scorecard-repo-token-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "repo_token" => "ghp_exampletoken" } }]
        )
      }
    ),
    "must not specify credential-material with: repo_token:"
  ],
  [
    "scorecard-repo-token-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "repo-token" => "${{ matrix.repo-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: repo-token:"
  ],
  [
    "scorecard-repo-token-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scorecard", "uses" => "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "REPO_TOKEN" => "${{ inputs.repo-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: repo_token:"
  ],
  [
    "job-with-repo-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "repo_token" => "${{ inputs.repo-token }}" } }
      }
    ),
    "must not specify credential-material with: repo_token:"
  ],
  [
    "ssh-agent-private-key-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SSH", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ssh_private_key" => "${{ inputs.ssh-private-key }}" } }]
        )
      }
    ),
    "must not specify credential-material with: ssh_private_key:"
  ],
  [
    "ssh-agent-private-key-underscore-twin-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "SSH", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SSH_PRIVATE_KEY" => "-----BEGIN OPENSSH PRIVATE KEY-----" } }]
        )
      }
    ),
    "must not specify credential-material with: ssh_private_key:"
  ],
  [
    "gcp-service-account-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Auth", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "service-account" => "${{ inputs.service-account }}" } }]
        )
      }
    ),
    "must not specify credential-material with: service-account:"
  ],
  [
    "gcp-credentials-json-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Auth", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "credentials-json" => "${{ inputs.credentials-json }}" } }]
        )
      }
    ),
    "must not specify credential-material with: credentials-json:"
  ],
  [
    "job-with-role-to-assume-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "role_to_assume" => "${{ inputs.role-to-assume }}" } }
      }
    ),
    "must not specify credential-material with: role_to_assume:"
  ],
  [
    "checkout-case-variant-persist-credentials-true",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "Persist-Credentials" => true } }
          ]
        )
      }
    ),
    "case-variant persist-credentials"
  ],
  [
    "checkout-case-variant-persist-credentials-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "PERSIST-CREDENTIALS" => "${{ inputs.persist }}" } }
          ]
        )
      }
    ),
    "case-variant persist-credentials"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Self-test the separator-twin derivation for the destination,
# checkout and permission-prefix gates: the runner resolves every
# `with:` key to the same INPUT_* hand-off regardless of hyphen vs
# underscore, but the destination and checkout gates matched only
# the exact listed spelling (the credential gate already derived
# twins mechanically). Prove each twin below is flagged (step,
# job-level reusable-call and composite shapes), and that static
# twins plus unambiguous false/false persist twins stay green.
[
  [
    "setup-node-registry-url-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "registry_url" => "${{ inputs.registry }}" } }]
        )
      }
    ),
    "with: registry_url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-output-file-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output_file" => "${{ inputs.report }}" } }]
        )
      }
    ),
    "with: output_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-source-root-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Init CodeQL", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "source_root" => "${{ matrix.src }}" } }]
        )
      }
    ),
    "with: source_root must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-sarif-checkout-path-hyphen-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "checkout-path" => "${{ inputs.path }}" } }]
        )
      }
    ),
    "with: checkout-path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-working-directory-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "working_directory" => "${{ inputs.wd }}" } }
      }
    ),
    "with: working_directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "checkout-ssh-key-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh_key" => "${{ inputs.ssh }}" } }
          ]
        )
      }
    ),
    "must not override checkout ssh-key:"
  ],
  [
    "checkout-ssh-known-hosts-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh_known_hosts" => "evil.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" } }
          ]
        )
      }
    ),
    "must not override checkout ssh-known-hosts:"
  ],
  [
    "checkout-github-server-url-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "github_server_url" => "${{ inputs.server-url }}" } }
          ]
        )
      }
    ),
    "must not override checkout github-server-url:"
  ],
  [
    "checkout-persist-credentials-underscore-twin-true",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "persist_credentials" => true } }
          ]
        )
      }
    ),
    "case-variant persist-credentials"
  ],
  [
    "app-token-permission-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "permission_contents" => "write" } }]
        )
      }
    ),
    "must not specify credential-material with: permission_contents:"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Static twins stay legitimate (twin derivation holds the selected
# value, not the spelling), as does a persist twin set to false
# beside the canonical false (every resolution agrees).
[
  [
    "static-destination-underscore-twin-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node.js", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "registry_url" => "https://registry.npmjs.org/" } }]
        )
      }
    )
  ],
  [
    "checkout-persist-credentials-underscore-twin-both-false-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [
            { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "persist_credentials" => false } }
          ]
        )
      }
    )
  ]
].each do |case_name, ok_doc|
  assert_true(
    audit_workflow_or_template_doc(case_name, ok_doc, require_workflow_call: false).empty?,
    "validator self-test #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Composite-step twins: the same derivation applies one level down.
[
  [
    "composite-working-directory-underscore-twin",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "working_directory" => "${{ inputs.wd }}" } }] } },
    "with: working_directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-checkout-ssh-key-underscore-twin",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh_key" => "${{ inputs.ssh }}" } }] } },
    "must not override checkout ssh-key:"
  ],
  [
    "composite-app-token-permission-underscore-twin",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "permission_contents" => "write" } }] } },
    "must not specify credential-material with: permission_contents:"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Self-test the file/command-selection with: inputs (body-file,
# docker-image, target-file, command, args): each names a file the
# action reads (or the image/command/arguments it executes) -- the
# same file/execution selection one input name over from the
# already-gated body_path/body-path, image/image-ref and
# build-args/leanchecker-args spellings -- but none of them was in the
# destination list, so each template below passed with zero errors.
# Prove each is flagged (step, job-level reusable-call and composite
# shapes, case variants and separator twins), and that static and
# sanctioned-composition values stay green.
[
  [
    "comment-body-file-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body-file" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "comment-body-file-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body_file" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "comment-body-file-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "BODY-FILE" => "${{ inputs.notes-file }}" } }]
        )
      }
    ),
    "with: body-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-docker-image-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "docker-image" => "${{ inputs.image }}" } }]
        )
      }
    ),
    "with: docker-image must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-docker-image-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "docker_image" => "${{ inputs.image }}" } }]
        )
      }
    ),
    "with: docker_image must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-target-file-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target-file" => "${{ inputs.manifest }}" } }]
        )
      }
    ),
    "with: target-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-target-file-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target_file" => "${{ inputs.manifest }}" } }]
        )
      }
    ),
    "with: target_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-command-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "command" => "${{ inputs.subcommand }}" } }]
        )
      }
    ),
    "with: command must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-command-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Command" => "${{ inputs.subcommand }}" } }]
        )
      }
    ),
    "with: command must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-args-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "args" => "${{ inputs.flags }}" } }]
        )
      }
    ),
    "with: args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "snyk-args-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ARGS" => "${{ inputs.flags }}" } }]
        )
      }
    ),
    "with: args must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-body-file-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "body-file" => "${{ inputs.notes-file }}" } }
      }
    ),
    "with: body-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-docker-image-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "docker-image" => "${{ inputs.image }}" } }
      }
    ),
    "with: docker-image must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-command-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "command" => "${{ inputs.subcommand }}" } }
      }
    ),
    "with: command must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-body-file-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body-file" => "${{ inputs.notes-file }}" } }] } },
    "with: body-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-docker-image-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "docker-image" => "${{ inputs.image }}" } }] } },
    "with: docker-image must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-target-file-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target-file" => "${{ inputs.manifest }}" } }] } },
    "with: target-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-command-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "command" => "${{ inputs.subcommand }}" } }] } },
    "with: command must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-args-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "args" => "${{ inputs.flags }}" } }] } },
    "with: args must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Static and sanctioned-composition values of the new keys stay
# legitimate (the gate holds the interpolated selection, not the
# input name's presence).
[
  [
    "static-body-file-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body-file" => "docs/notes.md" } }]
        )
      }
    )
  ],
  [
    "sanctioned-runner-temp-body-file-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Comment", "uses" => "peter-evans/create-or-update-comment@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body-file" => "${{ runner.temp }}/notes.md" } }]
        )
      }
    )
  ],
  [
    "static-docker-image-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "docker-image" => "alpine:3.20" } }]
        )
      }
    )
  ],
  [
    "static-target-file-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "target-file" => "package.json" } }]
        )
      }
    )
  ],
  [
    "static-command-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "command" => "test" } }]
        )
      }
    )
  ],
  [
    "static-args-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "snyk/actions@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "args" => "--file=package.json" } }]
        )
      }
    )
  ]
].each do |case_name, ok_doc|
  assert_true(
    audit_workflow_or_template_doc(case_name, ok_doc, require_workflow_call: false).empty?,
    "validator self-test #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Self-test the build-execution and scanner-delivery with: inputs (push,
# load, pull, provenance, attests, skip-db-update, skip-java-db-update,
# skip-policy-update, output-format, only-fixed, image-digest,
# if-no-files-found): each decides whether the builder publishes, which
# base images it pulls, which attestations it generates, whether the
# scanner updates its vulnerability database, which report format it
# emits, which vulnerabilities it reports, which image digest it scans
# or whether a missing artifact fails the job -- the same execution /
# false-green selection one input name over from the already-gated
# tags/builder/fail-build/format spellings -- but none of them was in the
# destination list, so each template below passed with zero errors.
# Prove each is flagged (step, job-level reusable-call and composite
# shapes, case variants and separator twins), and that static and
# sanctioned-composition values stay green.
[
  [
    "build-push-push-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "push" => "${{ inputs.push }}" } }]
        )
      }
    ),
    "with: push must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-push-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "PUSH" => "${{ inputs.push }}" } }]
        )
      }
    ),
    "with: push must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-load-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "load" => "${{ inputs.load }}" } }]
        )
      }
    ),
    "with: load must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-pull-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "pull" => "${{ inputs.pull }}" } }]
        )
      }
    ),
    "with: pull must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-provenance-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "provenance" => "${{ inputs.provenance }}" } }]
        )
      }
    ),
    "with: provenance must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "build-push-attests-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "attests" => "${{ inputs.attests }}" } }]
        )
      }
    ),
    "with: attests must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-db-update-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-db-update" => "${{ inputs.skip-db }}" } }]
        )
      }
    ),
    "with: skip-db-update must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-db-update-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip_db_update" => "${{ inputs.skip-db }}" } }]
        )
      }
    ),
    "with: skip_db_update must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-java-db-update-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-java-db-update" => "${{ inputs.skip-java-db }}" } }]
        )
      }
    ),
    "with: skip-java-db-update must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "trivy-skip-policy-update-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-policy-update" => "${{ inputs.skip-policy }}" } }]
        )
      }
    ),
    "with: skip-policy-update must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-output-format-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-format" => "${{ inputs.format }}" } }]
        )
      }
    ),
    "with: output-format must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-only-fixed-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "only-fixed" => "${{ inputs.only-fixed }}" } }]
        )
      }
    ),
    "with: only-fixed must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "anchore-image-digest-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "image-digest" => "${{ inputs.digest }}" } }]
        )
      }
    ),
    "with: image-digest must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-artifact-if-no-files-found-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload", "uses" => "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "if-no-files-found" => "${{ inputs.on-missing }}" } }]
        )
      }
    ),
    "with: if-no-files-found must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "upload-artifact-if-no-files-found-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload", "uses" => "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "if_no_files_found" => "${{ inputs.on-missing }}" } }]
        )
      }
    ),
    "with: if_no_files_found must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-push-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "push" => "${{ inputs.push }}" } }
      }
    ),
    "with: push must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-skip-db-update-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "skip-db-update" => "${{ inputs.skip-db }}" } }
      }
    ),
    "with: skip-db-update must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-build-push-push-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "push" => "${{ inputs.push }}" } }] } },
    "with: push must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-skip-db-update-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-db-update" => "${{ inputs.skip-db }}" } }] } },
    "with: skip-db-update must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-upload-artifact-if-no-files-found-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Upload", "uses" => "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "if-no-files-found" => "${{ inputs.on-missing }}" } }] } },
    "with: if-no-files-found must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Static and sanctioned-composition values of the new keys stay
# legitimate (the gate holds the interpolated selection, not the
# input name's presence).
[
  [
    "static-build-push-execution-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "push" => "false", "load" => "true", "pull" => "true", "provenance" => "true", "attests" => "type=provenance" } }]
        )
      }
    )
  ],
  [
    "static-trivy-skip-db-update-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "skip-db-update" => "false", "skip-java-db-update" => "false", "skip-policy-update" => "false" } }]
        )
      }
    )
  ],
  [
    "static-anchore-output-format-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-format" => "sarif", "only-fixed" => "false", "image-digest" => "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } }]
        )
      }
    )
  ],
  [
    "static-upload-artifact-if-no-files-found-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Upload", "uses" => "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "if-no-files-found" => "error" } }]
        )
      }
    )
  ]
].each do |case_name, ok_doc|
  assert_true(
    audit_workflow_or_template_doc(case_name, ok_doc, require_workflow_call: false).empty?,
    "validator self-test #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Self-test the builder-daemon with: inputs (driver-opts, buildkitd-flags,
# buildkitd-config, buildkitd-config-inline): each decides how the BuildKit
# builder daemon itself is configured and executed -- which buildkit image
# it runs, which daemon flags it starts with, and which daemon config it
# reads -- the same execution-configuration hole one input name over from
# the already-gated setup-buildx driver:/endpoint: and build-push
# builder: spellings -- but none of them was in the destination list, so
# each template below passed with zero errors. Prove each is flagged
# (step, job-level reusable-call and composite shapes, case variants and
# separator twins), and that static and sanctioned-composition values stay
# green.
[
  [
    "setup-buildx-driver-opts-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "driver-opts" => "${{ inputs.driver-opts }}" } }]
        )
      }
    ),
    "with: driver-opts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-driver-opts-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "DRIVER-OPTS" => "${{ inputs.driver-opts }}" } }]
        )
      }
    ),
    "with: driver-opts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-driver-opts-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "driver_opts" => "${{ inputs.driver-opts }}" } }]
        )
      }
    ),
    "with: driver_opts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-buildkitd-flags-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-flags" => "${{ inputs.buildkitd-flags }}" } }]
        )
      }
    ),
    "with: buildkitd-flags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-buildkitd-flags-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd_flags" => "${{ inputs.buildkitd-flags }}" } }]
        )
      }
    ),
    "with: buildkitd_flags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-buildkitd-config-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-config" => "${{ inputs.buildkitd-config }}" } }]
        )
      }
    ),
    "with: buildkitd-config must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-buildx-buildkitd-config-inline-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-config-inline" => "${{ inputs.buildkitd-config-inline }}" } }]
        )
      }
    ),
    "with: buildkitd-config-inline must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-driver-opts-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "driver-opts" => "${{ inputs.driver-opts }}" } }
      }
    ),
    "with: driver-opts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-buildkitd-flags-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "buildkitd-flags" => "${{ inputs.buildkitd-flags }}" } }
      }
    ),
    "with: buildkitd-flags must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-setup-buildx-driver-opts-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "driver-opts" => "${{ inputs.driver-opts }}" } }] } },
    "with: driver-opts must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-setup-buildx-buildkitd-flags-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-flags" => "${{ inputs.buildkitd-flags }}" } }] } },
    "with: buildkitd-flags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-setup-buildx-buildkitd-config-inline-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-config-inline" => "${{ inputs.buildkitd-config-inline }}" } }] } },
    "with: buildkitd-config-inline must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Static and sanctioned-composition values of the new keys stay
# legitimate (the gate holds the interpolated selection, not the
# input name's presence).
[
  [
    "static-setup-buildx-daemon-config-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "driver" => "docker-container", "driver-opts" => "image=moby/buildkit:v0.16.0", "buildkitd-flags" => "--oci-worker-net=none", "buildkitd-config" => "./buildkitd.toml", "buildkitd-config-inline" => "[registry.'docker.io'.mirrors]" } }]
        )
      }
    )
  ],
  [
    "sanctioned-setup-buildx-buildkitd-config-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Buildx", "uses" => "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "buildkitd-config" => "${{ runner.temp }}/buildkitd.toml" } }]
        )
      }
    )
  ]
].each do |case_name, ok_doc|
  assert_true(
    audit_workflow_or_template_doc(case_name, ok_doc, require_workflow_call: false).empty?,
    "validator self-test #{case_name} must pass audit_workflow_or_template_doc"
  )
end

# Self-test the toolchain-download mirror with: inputs (mirror,
# mirror-token): `mirror:` names the base URL the setup action
# downloads the toolchain binary from -- actions/setup-node's
# "alternative mirror to download Node.js binaries from" and
# actions/setup-python's "Base URL for downloading Python
# distributions" -- and `mirror-token:` is the bearer token sent
# verbatim as the Authorization header to that host. Both are the
# toolchain-download hole one input name over from the already-gated
# setup-node `registry-url:` (npm registry tarballs the runner
# installs and executes), setup-go's `go-download-base-url:` (the
# Go toolchain mirror) and setup-dotnet's `source-url:` (the NuGet
# feed) -- but neither name was in either gate list, so each template
# below passed with zero errors while the shared self-hosted runner
# downloaded and executed the Node.js/Python toolchain from a
# caller-selected host. Prove `mirror:` interpolation is flagged
# (step, job-level reusable-call and composite shapes, case
# variants) and that a static mirror stays green, and prove
# `mirror-token:` presence is flagged on the same shapes (presence,
# not interpolation -- the action writes the token to the download
# request before any validating run: script can screen it, exactly
# like the checkout token:/ssh-key: ban).
[
  [
    "setup-node-mirror-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror" => "${{ inputs.mirror }}" } }]
        )
      }
    ),
    "with: mirror must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-python-mirror-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Python", "uses" => "actions/setup-python@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror" => "${{ inputs.mirror }}" } }]
        )
      }
    ),
    "with: mirror must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "setup-node-mirror-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "MIRROR" => "${{ inputs.mirror }}" } }]
        )
      }
    ),
    "with: mirror must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-mirror-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "mirror" => "${{ inputs.mirror }}" } }
      }
    ),
    "with: mirror must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-setup-node-mirror-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror" => "${{ inputs.mirror }}" } }] } },
    "with: mirror must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# A static mirror value stays legitimate (the destination gate holds
# the interpolated selection, not the input name's presence).
assert_true(
  audit_workflow_or_template_doc(
    "static-setup-node-mirror-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror" => "https://nodejs.org/dist" } }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "validator self-test static-setup-node-mirror-ok must pass audit_workflow_or_template_doc"
)

[
  [
    "setup-node-mirror-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror-token" => "${{ inputs.mirror-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: mirror-token:"
  ],
  [
    "setup-node-mirror-token-static",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror-token" => "Bearer hardcoded" } }]
        )
      }
    ),
    "must not specify credential-material with: mirror-token:"
  ],
  [
    "setup-node-mirror-token-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "MIRROR-TOKEN" => "${{ inputs.mirror-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: mirror-token:"
  ],
  [
    "setup-node-mirror-token-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror_token" => "${{ inputs.mirror-token }}" } }]
        )
      }
    ),
    "must not specify credential-material with: mirror_token:"
  ],
  [
    "job-with-mirror-token-expression",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "mirror-token" => "${{ inputs.mirror-token }}" } }
      }
    ),
    "must not specify credential-material with: mirror-token:"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-setup-node-mirror-token-expression",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup Node", "uses" => "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "mirror-token" => "${{ inputs.mirror-token }}" } }] } },
    "must not specify credential-material with: mirror-token:"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Self-test the toolchain-version and SARIF-directory with: inputs
# (cosign-release, output-dir): `cosign-release:` names the cosign
# release version the installer downloads and executes ("cosign
# release version to be installed", including `main` for installing
# from the main branch), one input name over from the already-gated
# same-action `install-dir:` (where that binary is installed); and
# `output-dir:` is the directory the CodeQL analyze step saves its
# SARIF results to, one input name over from the already-gated
# same-action `sarif-file:`/`category:` result-delivery inputs.
# Both passed this audit with zero errors while the runner
# downloaded and executed an unscreened signing-toolchain binary,
# or wrote analysis results to a caller-selected directory outside
# the job workspace on the shared self-hosted pool. Prove each
# interpolation is flagged (step, job-level reusable-call and
# composite shapes, case variants, underscore twins) and that
# static selections stay green.
[
  [
    "cosign-installer-cosign-release-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cosign-release" => "${{ inputs.cosign-release }}" } }]
        )
      }
    ),
    "with: cosign-release must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "cosign-installer-cosign-release-case-variant",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "COSIGN-RELEASE" => "${{ inputs.cosign-release }}" } }]
        )
      }
    ),
    "with: cosign-release must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "cosign-installer-cosign-release-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cosign_release" => "${{ inputs.cosign-release }}" } }]
        )
      }
    ),
    "with: cosign_release must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-cosign-release-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "cosign-release" => "${{ inputs.cosign-release }}" } }
      }
    ),
    "with: cosign-release must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-cosign-installer-cosign-release-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cosign-release" => "${{ inputs.cosign-release }}" } }] } },
    "with: cosign-release must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# A static cosign-release stays legitimate (the destination gate holds
# the interpolated selection, not the input name's presence).
assert_true(
  audit_workflow_or_template_doc(
    "static-cosign-installer-cosign-release-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Install cosign", "uses" => "sigstore/cosign-installer@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cosign-release" => "v3.1.5", "install-dir" => "$HOME/.cosign" } }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "validator self-test static-cosign-installer-cosign-release-ok must pass audit_workflow_or_template_doc"
)

[
  [
    "codeql-analyze-output-dir-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action/analyze@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-dir" => "${{ inputs.output-dir }}" } }]
        )
      }
    ),
    "with: output-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "codeql-analyze-output-dir-underscore-twin",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action/analyze@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output_dir" => "${{ inputs.output-dir }}" } }]
        )
      }
    ),
    "with: output_dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "job-with-output-dir-interpolated",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "output-dir" => "${{ inputs.output-dir }}" } }
      }
    ),
    "with: output-dir must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_workflow_or_template_doc(case_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

[
  [
    "composite-codeql-analyze-output-dir-interpolated",
    { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action/analyze@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-dir" => "${{ inputs.output-dir }}" } }] } },
    "with: output-dir must not interpolate unvalidated ${{ }} expressions"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# A static output-dir stays legitimate (the destination gate holds the
# interpolated selection, not the input name's presence).
assert_true(
  audit_workflow_or_template_doc(
    "static-codeql-analyze-output-dir-ok",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge(
          "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output-dir" => "../results" } }]
        )
      }
    ),
    require_workflow_call: false
  ).empty?,
  "validator self-test static-codeql-analyze-output-dir-ok must pass audit_workflow_or_template_doc"
)

# Self-test the execution/credential-delivery toggle spellings: pnpm/
# action-setup's `run_install:` runs `pnpm install` (executing the
# workspace lifecycle scripts) when true, astral-sh/setup-uv's
# `enable-cache:` turns on the actions/cache restore/save of the
# gated `cache-local-path:` directory, softprops/action-gh-release's
# `fail_on_unmatched_files:` is the failure-behaviour twin of the
# already-gated upload-artifact `if-no-files-found:`,
# actions/upload-artifact's `include-hidden-files:` widens the gated
# `path:`/`pattern:` file selection to hidden files,
# google-github-actions/auth's `create_credentials_file:`/
# `cleanup_credentials:` are the credential-file lifecycle analogue
# of the already-gated checkout `persist-credentials:`,
# aws-actions/configure-aws-credentials' `output-credentials:`
# decides whether the minted session credentials are exported to
# the job environment, and docker/build-push-action's `no-cache:`
# forces every build RUN layer to re-execute -- each one input
# name over from an already-gated neighbour, so an interpolated
# selection passed this audit with zero errors while the runner
# installed dependencies, restored a cache, masked a missing
# release asset as success, published hidden files, wrote (or
# left) a credentials file, exported (or withheld) minted
# credentials, or rebuilt unscreened. Prove each spelling is
# flagged at step, job and composite level, in both separator
# spellings, and that a static selection stays legitimate.
TOGGLE_FIXTURES = [
  ["pnpm-run-install", "pnpm/action-setup@0057852bfaa89a56745cba8c7296529d2fc39830", "run_install", "run-install", false],
  ["setup-uv-enable-cache", "astral-sh/setup-uv@0057852bfaa89a56745cba8c7296529d2fc39830", "enable-cache", "enable_cache", false],
  ["gh-release-fail-on-unmatched-files", "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "fail_on_unmatched_files", "fail-on-unmatched-files", true],
  ["upload-artifact-include-hidden-files", "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "include-hidden-files", "include_hidden_files", false],
  ["google-auth-create-credentials-file", "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "create_credentials_file", "create-credentials-file", true],
  ["google-auth-cleanup-credentials", "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "cleanup_credentials", "cleanup-credentials", true],
  ["aws-output-credentials", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "output-credentials", "output_credentials", true],
  ["build-push-no-cache", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "no-cache", "no_cache", false]
].freeze
TOGGLE_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Toggle", "uses" => uses, "with" => { key => "${{ inputs.toggle }}" } }, key],
    ["step-twin-#{case_name}", { "name" => "Toggle", "uses" => uses, "with" => { twin => "${{ inputs.toggle }}" } }, twin]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.toggle }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Toggle", "uses" => uses, "with" => { key => "${{ inputs.toggle }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Toggle", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the setup-java destination spellings: actions/setup-java's
# `jdk-file:` is the real (documented) spelling of the compressed-JDK
# location input -- the destination gate holds `jdkfile:` (the
# deprecated camel alias `jdkFile:` downcases to it), but the real
# hyphenated spelling never matched the gate's list, so
# `jdk-file: ${{ inputs.jdk }}` read a caller-selected JDK archive with
# zero errors while the runner extracted it onto the shared self-hosted
# pool; `java-version-file:` is the version-manifest sibling of the
# already-gated node/python/go-version-file family (which manifest the
# action reads to resolve the toolchain it downloads); `mvn-repositories:`
# / `mvn-plugin-repositories:` select the Maven dependency and plugin
# repository URLs the action downloads build dependencies and
# build-executing plugins from (network destinations one input name
# over from the already-gated source-url:; plugin repositories are
# code-bearing, as their plugins execute during the build); and
# `mvn-mirrors:` selects the mirror URLs every other repository's
# artefacts are proxied through (the exact analogue of the already-
# gated setup-node `mirror:`). Prove each spelling is flagged at step,
# job and composite level, in both separator spellings, and that a
# static selection stays legitimate. The companion credential spellings
# (`mvn-server-credentials:` / `mvn-server-repository-origins:`) are
# proved below through the presence ban instead.
SETUP_JAVA_DESTINATION_FIXTURES = [
  ["setup-java-jdk-file", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "jdk-file", "jdk_file", "./jdk.tar.gz"],
  ["setup-java-java-version-file", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "java-version-file", "java_version_file", ".java-version"],
  ["setup-java-mvn-repositories", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-repositories", "mvn_repositories", "custom:https://repo.maven.apache.org/maven2:false"],
  ["setup-java-mvn-plugin-repositories", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-plugin-repositories", "mvn_plugin_repositories", "plugins:https://repo.maven.apache.org/maven2:false"],
  ["setup-java-mvn-mirrors", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-mirrors", "mvn_mirrors", "mirror:https://repo.maven.apache.org/maven2:central"]
].freeze
SETUP_JAVA_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key],
    ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the setup-java credential spellings: actions/setup-java's
# `mvn-server-credentials:` is the multiline Maven server credential
# list (`server-id:USERNAME_ENV:PASSWORD_ENV`) the action writes into
# the generated ~/.m2 settings.xml, one input name over from the
# already-gated anchore `registry-credentials:` -- and the exact
# analogue of the already-gated build-push `secret-envs:` (names
# binding env values to their credential role). Its companion
# `mvn-server-repository-origins:` is the credential-origin selection
# (`server-id:repository-origin`) deciding which repository origins
# the configured credentials are released to -- the credential-scope
# selection analogue of docker/login's already-gated `scope:`, one
# action over. Prove each spelling is flagged BY PRESENCE (static and
# interpolated alike, matching the repo_token precedent) at step, job
# and composite level, in both separator spellings and in any case.
SETUP_JAVA_CREDENTIAL_FIXTURES = [
  ["setup-java-mvn-server-credentials", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-server-credentials", "mvn_server_credentials", "central:MAVEN_USER:MAVEN_PASS"],
  ["setup-java-mvn-server-repository-origins", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-server-repository-origins", "mvn_server_repository_origins", "central:https://repo.maven.apache.org/maven2"]
].freeze
SETUP_JAVA_CREDENTIAL_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.mvn-credentials }}" } }, key],
    ["step-static-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => static_value } }, key],
    ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.mvn-credentials }}" } }, twin],
    ["step-case-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key.upcase => static_value } }, key]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
      "validator self-test #{sub_name} must catch credential-material with: #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.mvn-credentials }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test job-with-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.mvn-credentials }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test composite-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
end

# Self-test the codeql external-repository token spelling:
# github/codeql-action/init's `external-repository-token:` ("A token
# for fetching external config files and queries if they reside in
# a private repository in the same GitHub instance that is running
# this action") is caller-supplied credential material written to
# the shared runner by the action before any validating run:
# script can screen it -- the `token:` hole one input name over
# from the already-gated `token:`/`github-token:` on the same
# action. Prove the spelling is flagged BY PRESENCE (static and
# interpolated alike, matching the repo_token precedent) at step,
# job and composite level, in both separator spellings and in any
# case.
CODEQL_CREDENTIAL_FIXTURES = [
  ["codeql-external-repository-token", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "external-repository-token", "external_repository_token", "ghp_exampletoken"]
].freeze
CODEQL_CREDENTIAL_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.repo-token }}" } }, key],
    ["step-static-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => static_value } }, key],
    ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.repo-token }}" } }, twin],
    ["step-case-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key.upcase => static_value } }, key]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
      "validator self-test #{sub_name} must catch credential-material with: #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.repo-token }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test job-with-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.repo-token }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test composite-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
end

# Self-test the build-push/AWS/setup-dotnet destination spellings:
# docker/build-push-action's `iidfile:` ("Path to the file to write
# image ID to") and `metadata-file:` ("Path to the file to write
# build metadata to") are file-write destinations one input name
# over from the already-gated `output-file:`/`results_file:` pair --
# a caller-selected value directs the builder's write outside the
# job workspace on the shared self-hosted pool. configure-aws-
# credentials' `output-env-credentials:` decides whether the
# minted session credentials are exported to the environment of
# the steps that follow, the credential-delivery toggle one input
# name over from the already-gated `output-credentials:` on the
# same action. And actions/setup-dotnet's
# `cache-package-directories:` selects the directories whose NuGet
# packages the action restores/saves, the cache-destination
# analogue one input name over from the already-gated
# `cache-directory:` on the same action -- a restored cache is
# extracted before any validating run: script can screen it.
# Prove each spelling is flagged at step, job and composite level,
# in both separator spellings, and that a static selection stays
# legitimate.
BUILD_PUSH_AWS_DOTNET_DESTINATION_FIXTURES = [
  ["build-push-iidfile", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "iidfile", nil, "./image-id.txt"],
  ["build-push-metadata-file", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "metadata-file", "metadata_file", "./build-metadata.json"],
  ["aws-output-env-credentials", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "output-env-credentials", "output_env_credentials", "true"],
  ["setup-dotnet-cache-package-directories", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "cache-package-directories", "cache_package_directories", "~/.nuget/packages"]
].freeze
BUILD_PUSH_AWS_DOTNET_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the build-push/AWS/setup-node destination spellings:
# docker/build-push-action's `add-hosts:` ("List of a customs
# host-to-IP mapping", e.g. `docker:10.180.0.1` -- the extra
# /etc/hosts entries the build containers resolve) is a network
# destination one input name over from the already-gated
# `network:`/`driver:` pair -- a caller-selected mapping redirects
# build-time host resolution unscreened. Its `allow:` ("List of
# extra privileged entitlement", e.g. `network.host,security.
# insecure`) selects the privileged BuildKit entitlements the
# build runs with -- caller-selected privilege scope one input
# name over from the already-gated `driver:` on the same action.
# configure-aws-credentials' `sts-endpoint:` ("Custom STS endpoint
# URL... instead of the default AWS STS endpoint for the region")
# is a network destination one input name over from the
# already-gated `http-proxy:` -- every assume-role call, and the
# minted credentials it returns, transit the caller-chosen
# endpoint. Its `web-identity-token-file:` ("Use the web identity
# token file from the provided file system path in order to assume
# an IAM role using a web identity") is a file-read destination
# one input name over from the already-gated `secret-files:` --
# the action reads the OIDC token from a caller-selected path.
# And actions/setup-node's `always-auth:` ("Set always-auth in
# npmrc") decides whether the action writes registry auth to the
# .npmrc config -- the credential-delivery toggle one input name
# over from the already-gated `output-env-credentials:` on
# configure-aws-credentials. Prove each spelling is flagged at
# step, job and composite level, in both separator spellings, and
# that a static selection stays legitimate.
BUILD_PUSH_AWS_DESTINATION_FIXTURES = [
  ["build-push-add-hosts", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "add-hosts", "add_hosts", "docker:10.180.0.1"],
  ["build-push-allow", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "allow", nil, "network.host"],
  ["aws-sts-endpoint", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "sts-endpoint", "sts_endpoint", "https://sts.amazonaws.com"],
  ["aws-web-identity-token-file", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "web-identity-token-file", "web_identity_token_file", "/run/secrets/oidc-token"],
  ["setup-node-always-auth", "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "always-auth", "always_auth", "true"]
].freeze
BUILD_PUSH_AWS_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

BAKE_DESTINATION_FIXTURES = [
  ["bake-source", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "source", nil, "."],
  ["bake-set", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "set", nil, "*.tags=ghcr.io/awkronos/app"],
  ["bake-vars", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "vars", nil, "VERSION=1.2.3"],
  ["bake-targets", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "targets", nil, "app"]
].freeze
BAKE_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

METADATA_DESTINATION_FIXTURES = [
  ["metadata-bake-target", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "bake-target", nil, "app"],
  ["metadata-labels", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "labels", nil, "org.opencontainers.image.version=1.2.3"],
  ["metadata-annotations", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "annotations", nil, "org.opencontainers.image.title=app"]
].freeze
METADATA_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

BUILDEVAL_DESTINATION_FIXTURES = [
  ["build-push-call", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "call", nil, "build"],
  ["build-push-no-cache-filters", "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "no-cache-filters", "no_cache_filters", "base"],
  ["bake-call", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "call", nil, "build"]
].freeze
BUILDEVAL_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# actions/checkout's `allow-unsafe-pr-checkout:` is the pwn-request toggle
# one input name over from the already-gated `persist-credentials:` on the
# same action: its action.yml documents it as "Required to check out fork
# pull request code from a workflow triggered by pull_request_target or
# workflow_run... fetching and executing a fork's code in that trusted
# context commonly leads to pwn request vulnerabilities." A static true,
# an expression (`${{ inputs.allow-unsafe }}`, `${{ matrix.x }}`), a
# case-variant key or the underscore twin therefore all opt the shared
# self-hosted pool into executing fork code under the base repo's token
# and secrets. Prove each shape is caught (expression shapes through the
# shared destination gate at step, job-level and composite level; every
# non-false shape through the checkout-specific must-be-false gate), and
# that an explicit boolean false stays legitimate.
UNSAFE_PR_CHECKOUT_FIXTURES = [
  ["checkout-allow-unsafe-pr-checkout", "allow-unsafe-pr-checkout", "allow_unsafe_pr_checkout"],
  ["checkout-allow-unsafe-pr-checkout-case-variant", "Allow-Unsafe-PR-Checkout", "allow_unsafe_pr_checkout"]
].freeze
UNSAFE_PR_CHECKOUT_FIXTURES.each do |case_name, key, twin|
  [
    ["step-#{case_name}", { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, key => "${{ inputs.allow-unsafe }}" } }, key],
    ["step-twin-#{case_name}", { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, twin => "${{ matrix.allow-unsafe }}" } }, twin]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("actions/checkout with: allow-unsafe-pr-checkout must be false") },
      "validator self-test #{sub_name} must catch allow-unsafe-pr-checkout #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key.downcase} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key.downcase} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, key => "${{ inputs.allow-unsafe }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("actions/checkout with: allow-unsafe-pr-checkout must be false") },
    "validator self-test composite-#{case_name} must catch allow-unsafe-pr-checkout, got #{errs.inspect}"
  )
end
[
  ["checkout-allow-unsafe-pr-checkout-literal-true", { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "allow-unsafe-pr-checkout" => true } }],
  ["checkout-allow-unsafe-pr-checkout-string-true", { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "allow-unsafe-pr-checkout" => "true" } }],
  ["checkout-allow-unsafe-pr-checkout-twin-true", { "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "allow_unsafe_pr_checkout" => true } }]
].each do |sub_name, step|
  bad_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
  )
  errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("actions/checkout with: allow-unsafe-pr-checkout must be false") },
    "validator self-test #{sub_name} must catch non-false allow-unsafe-pr-checkout, got #{errs.inspect}"
  )
end
static_false_doc = valid_template_fixture.merge(
  "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
    "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "allow-unsafe-pr-checkout" => false } }]
  ) }
)
assert_true(
  audit_workflow_or_template_doc("checkout-allow-unsafe-pr-checkout-false-ok", static_false_doc, require_workflow_call: false).empty?,
  "validator self-test checkout-allow-unsafe-pr-checkout-false-ok must pass audit_workflow_or_template_doc"
)

# Self-test the checkout sparse-checkout, metadata prefix/suffix/latest and
# Scorecard results-format/publish-results destination spellings (see the
# destination-list note above): `sparse-checkout:` names the paths checkout
# materialises, `prefix:`/`suffix:`/`latest:` select the tag affixes and
# latest-tag application on docker/metadata-action, and
# `results_format:`/`publish_results:` select the Scorecard report format
# and whether it is published. Prove each spelling is flagged at step, job
# and composite level, in both separator spellings, and that a static
# selection stays legitimate.
SPARSE_METADATA_SCORECARD_DESTINATION_FIXTURES = [
  ["checkout-sparse-checkout", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "sparse-checkout", "sparse_checkout", "src"],
  ["checkout-sparse-checkout-cone-mode", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "sparse-checkout-cone-mode", "sparse_checkout_cone_mode", false],
  ["metadata-prefix", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "prefix", nil, "v"],
  ["metadata-suffix", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "suffix", nil, "-alpine"],
  ["metadata-latest", "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "latest", nil, "auto"],
  ["scorecard-results-format", "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "results_format", "results-format", "sarif"],
  ["scorecard-publish-results", "ossf/scorecard-action@0057852bfaa89a56745cba8c7296529d2fc39830", "publish_results", "publish-results", true]
].freeze
SPARSE_METADATA_SCORECARD_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { "persist-credentials" => false, key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { "persist-credentials" => false, twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { "persist-credentials" => false, key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { "persist-credentials" => false, key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the create-github-app-token installation-id credential spelling:
# `installation-id:` selects the app installation whose token the action
# mints -- the principal-selection analogue of the already-gated `app-id:`
# on the same action (see the credential-list note above). Prove it is
# flagged BY PRESENCE (static and interpolated alike) at step, job and
# composite level, in both separator spellings and in any case.
INSTALLATION_ID_CREDENTIAL_FIXTURES = [
  ["create-github-app-token-installation-id", "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "installation-id", "installation_id", "123456"]
].freeze
INSTALLATION_ID_CREDENTIAL_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.installation }}" } }, key],
    ["step-static-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => static_value } }, key],
    ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.installation }}" } }, twin],
    ["step-case-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key.upcase => static_value } }, key]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
      "validator self-test #{sub_name} must catch credential-material with: #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.installation }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test job-with-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.installation }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test composite-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
end

# Self-test the remaining actions/checkout destination spellings (see the
# destination-list note above): `filter:` selects which objects the
# partial clone materialises alongside `sparse-checkout:`,
# `fetch-tags:`/`set-safe-directory:`/`show-progress:` select the tag
# fetching, safe-directory and progress behaviour, and
# `ssh-strict:`/`ssh-user:` select SSH host-key verification and the SSH
# user checkout clones as -- all applied before any validating run:
# script can screen them. Prove each spelling is flagged at step, job
# and composite level, in both separator spellings, and that a static
# selection stays legitimate.
CHECKOUT_REMAINING_DESTINATION_FIXTURES = [
  ["checkout-filter", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "filter", nil, "blob:none"],
  ["checkout-fetch-tags", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "fetch-tags", "fetch_tags", true],
  ["checkout-set-safe-directory", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "set-safe-directory", "set_safe_directory", true],
  ["checkout-show-progress", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "show-progress", "show_progress", true],
  ["checkout-ssh-strict", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "ssh-strict", "ssh_strict", true],
  ["checkout-ssh-user", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "ssh-user", "ssh_user", "git"]
].freeze
CHECKOUT_REMAINING_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Checkout", "uses" => uses, "with" => { "persist-credentials" => false, key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Checkout", "uses" => uses, "with" => { "persist-credentials" => false, twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Checkout", "uses" => uses, "with" => { "persist-credentials" => false, key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Checkout", "uses" => uses, "with" => { "persist-credentials" => false, key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the remaining pinned-action destination spellings (see the
# destination-list note above): docker/login-action's `server:` names
# the registry host the login rewrites credentials for, pnpm/action-
# setup's `store-dir:` names the pnpm store directory the setup
# installs into, github/codeql-action/init's
# `external-repository-queries:` names the query packs fetched from
# the caller-named external repository and executed as CodeQL code,
# and github/codeql-action/analyze's `gist-id:` names the gist the
# SARIF report is uploaded to -- all applied before any validating
# run: script can screen them. Prove each spelling is flagged at
# step, job and composite level, in both separator spellings, and
# that a static selection stays legitimate.
REMAINING_DESTINATION_FIXTURES = [
  ["docker-login-server", "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "server", nil, "docker.io"],
  ["pnpm-store-dir", "pnpm/action-setup@0057852bfaa89a56745cba8c7296529d2fc39830", "store-dir", "store_dir", "store"],
  ["codeql-external-repository-queries", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "external-repository-queries", "external_repository_queries", "security-and-quality"],
  ["codeql-analyze-gist-id", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "gist-id", "gist_id", "gist123"]
].freeze
REMAINING_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the github/codeql-action analyze gist-secret credential
# spelling: `gist-secret:` is the token the analyze step uses to
# upload the SARIF report to the caller-named gist -- the gist-auth
# twin of the already-gated trivy `github-pat:`/`token-setup-trivy:`
# pair and Scorecard `repo_token:` on the scanner actions (see the
# credential-list note above). Prove it is flagged BY PRESENCE
# (static and interpolated alike) at step, job and composite level,
# in both separator spellings and in any case.
GIST_SECRET_CREDENTIAL_FIXTURES = [
  ["codeql-analyze-gist-secret", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "gist-secret", "gist_secret", "ghp_exampletoken"]
].freeze
GIST_SECRET_CREDENTIAL_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Analyze", "uses" => uses, "with" => { key => "${{ inputs.gist-secret }}" } }, key],
    ["step-static-#{case_name}", { "name" => "Analyze", "uses" => uses, "with" => { key => static_value } }, key],
    ["step-twin-#{case_name}", { "name" => "Analyze", "uses" => uses, "with" => { twin => "${{ matrix.gist-secret }}" } }, twin],
    ["step-case-#{case_name}", { "name" => "Analyze", "uses" => uses, "with" => { key.upcase => static_value } }, key]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
      "validator self-test #{sub_name} must catch credential-material with: #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.gist-secret }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test job-with-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Analyze", "uses" => uses, "with" => { key => "${{ inputs.gist-secret }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test composite-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
end

# Self-test the credential-lifecycle, cloud-selection and toolchain-binary
# destination spellings (see the destination-list note above):
# actions/create-github-app-token's `skip-token-revoke:` decides whether
# the minted app token is revoked when the job ends, docker/login-
# action's `logout:` decides whether the registry login is cleaned up,
# azure/login's `environment:` selects the Azure cloud the login
# authenticates against, google-github-actions/auth's `token-format:`
# selects the credential token format, and setup actions'
# `architecture:` selects the CPU architecture of the toolchain binary
# downloaded and executed -- all applied before any validating run:
# script can screen them. Prove each spelling is flagged at step, job
# and composite level, in both separator spellings, and that a static
# selection stays legitimate.
LIFECYCLE_CLOUD_ARCHITECTURE_DESTINATION_FIXTURES = [
  ["create-github-app-token-skip-token-revoke", "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "skip-token-revoke", "skip_token_revoke", true],
  ["docker-login-logout", "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "logout", nil, true],
  ["azure-login-environment", "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "environment", nil, "AzurePublicCloud"],
  ["google-auth-token-format", "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "token-format", "token_format", "access_token"],
  ["setup-java-architecture", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "architecture", nil, "x64"]
].freeze
LIFECYCLE_CLOUD_ARCHITECTURE_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.destination }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.destination }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.destination }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the configure-aws-credentials role-external-id credential
# spelling: `role-external-id:` is the external-ID token the role
# trusts before assuming it -- the assume-role credential twin of the
# already-gated `role-to-assume:`/`audience:` pair on the same action
# (see the credential-list note above). Prove it is flagged BY
# PRESENCE (static and interpolated alike) at step, job and composite
# level, in both separator spellings and in any case.
ROLE_EXTERNAL_ID_CREDENTIAL_FIXTURES = [
  ["aws-role-external-id", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "role-external-id", "role_external_id", "example-external-id"]
].freeze
ROLE_EXTERNAL_ID_CREDENTIAL_FIXTURES.each do |case_name, uses, key, twin, static_value|
  [
    ["step-#{case_name}", { "name" => "Configure", "uses" => uses, "with" => { key => "${{ inputs.role-external-id }}" } }, key],
    ["step-static-#{case_name}", { "name" => "Configure", "uses" => uses, "with" => { key => static_value } }, key],
    ["step-twin-#{case_name}", { "name" => "Configure", "uses" => uses, "with" => { twin => "${{ matrix.role-external-id }}" } }, twin],
    ["step-case-#{case_name}", { "name" => "Configure", "uses" => uses, "with" => { key.upcase => static_value } }, key]
  ].each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
      "validator self-test #{sub_name} must catch credential-material with: #{expected_key}, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.role-external-id }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test job-with-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Configure", "uses" => uses, "with" => { key => "${{ inputs.role-external-id }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{key}:") },
    "validator self-test composite-#{case_name} must catch credential-material with: #{key}, got #{errs.inspect}"
  )
end

# Self-test the toolchain version-channel destination spellings (see the
# destination-list note above): the setup actions' `check-latest:`
# selects whether the newest toolchain revision resolves instead of the
# pinned one, setup-java's `distribution:` selects which JDK
# distribution binary is downloaded and executed, setup-dotnet's
# `dotnet-quality:` selects the GA/preview quality band of the SDK
# binary, setup-python's `allow-prereleases:` selects whether
# pre-release interpreter binaries are eligible, and setup-node's
# `lts:` selects the LTS version channel (including `latest`) the
# Node binary is resolved from -- all applied before any validating
# run: script can screen them. Prove each spelling is flagged at step,
# job and composite level, in both separator spellings, and that a
# static selection stays legitimate.
TOOLCHAIN_CHANNEL_DESTINATION_FIXTURES = [
  ["setup-node-check-latest", "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "check-latest", "check_latest", false],
  ["setup-java-distribution", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "distribution", nil, "temurin"],
  ["setup-dotnet-quality", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "dotnet-quality", "dotnet_quality", "GA"],
  ["setup-python-allow-prereleases", "actions/setup-python@0057852bfaa89a56745cba8c7296529d2fc39830", "allow-prereleases", "allow_prereleases", false],
  ["setup-node-lts", "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "lts", nil, "lts/iron"]
].freeze
TOOLCHAIN_CHANNEL_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.channel }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.channel }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.channel }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.channel }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the toolchain binary-selection and download-verification
# destination spellings (see the destination-list note above): setup-
# node's `allow-alpha:` admits alpha (pre-release) Node binaries when no
# stable release matches, setup-dotnet's `dotnet-channel:` selects the
# release channel (STS/LTS/a feature band) the SDK binary resolves
# from, its `workloads:` selects the additional SDK workloads
# (wasm-tools/maui/...) the action installs, setup-uv's `python-arch:`
# selects the Python build architecture, setup-python's
# `freethreaded:` selects the freethreaded interpreter build,
# setup-uv's `download-from-astral-mirror:` selects the Astral mirror
# host for the version manifest and uv release archives, its
# `manifest-file:` names the URL of the version manifest the action
# downloads to resolve the uv binary, its `venv-path:` names the venv
# path the action creates, its `checksum:` supplies the expected
# SHA-256 the downloaded uv binary is verified against and
# `require-checksums:` makes that verification mandatory,
# setup-java's `java-package:` selects the JDK/JRE package type
# downloaded, its `mvn-toolchain-vendor:` selects the Maven toolchain
# vendor alias, its `verify-signature:` enforces JDK signature
# verification and `verify-signature-public-key:` supplies the keys
# the download is verified against, and its
# `server-password-env-var:`/`server-username-env-var:`/
# `gpg-passphrase-env-var:` name the environment variables whose
# values the action hands off as the Maven server credentials and the
# GPG key passphrase -- all applied before any validating run: script
# can screen them. Prove each spelling is flagged at step, job and
# composite level, in both separator spellings, and that a static
# selection stays legitimate.
TOOLCHAIN_BINARY_DESTINATION_FIXTURES = [
  ["setup-node-allow-alpha", "actions/setup-node@0057852bfaa89a56745cba8c7296529d2fc39830", "allow-alpha", "allow_alpha", false],
  ["setup-dotnet-channel", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "dotnet-channel", "dotnet_channel", "LTS"],
  ["setup-dotnet-workloads", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "workloads", nil, "wasm-tools"],
  ["setup-uv-python-arch", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "python-arch", "python_arch", "x86_64"],
  ["setup-python-freethreaded", "actions/setup-python@0057852bfaa89a56745cba8c7296529d2fc39830", "freethreaded", nil, false],
  ["setup-uv-download-mirror", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "download-from-astral-mirror", "download_from_astral_mirror", "true"],
  ["setup-uv-manifest-file", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "manifest-file", "manifest_file", "https://example.com/versions.json"],
  ["setup-uv-venv-path", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "venv-path", "venv_path", ".venv"],
  ["setup-uv-checksum", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "checksum", nil, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["setup-uv-require-checksums", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "require-checksums", "require_checksums", true],
  ["setup-java-package", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "java-package", "java_package", "jdk"],
  ["setup-java-toolchain-vendor", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "mvn-toolchain-vendor", "mvn_toolchain_vendor", "temurin"],
  ["setup-java-verify-signature", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "verify-signature", "verify_signature", true],
  ["setup-java-verify-public-key", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "verify-signature-public-key", "verify_signature_public_key", "-----BEGIN PGP PUBLIC KEY BLOCK-----"],
  ["setup-java-server-password-env-var", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "server-password-env-var", "server_password_env_var", "MAVEN_PASSWORD"],
  ["setup-java-server-username-env-var", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "server-username-env-var", "server_username_env_var", "MAVEN_USERNAME"],
  ["setup-java-gpg-passphrase-env-var", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "gpg-passphrase-env-var", "gpg_passphrase_env_var", "GPG_PASSPHRASE"]
].freeze
TOOLCHAIN_BINARY_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.binary }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Setup", "uses" => uses, "with" => { twin => "${{ matrix.binary }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.binary }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => "${{ inputs.binary }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Setup", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the API-host, toolchain-download-server, check-muting,
# SARIF/attestation, bake and BuildKit-config destination spellings
# (see the destination-list note above): actions/github-script's
# `base-url:` names the GitHub REST API base URL the action connects
# to -- the exact twin of the already-gated `github-api-url:` on
# create-github-app-token and `github-server-url:` on checkout:
# `base-url: ${{ inputs.api-url }}` redirects the script's token-
# authenticated API calls to a caller-chosen host before any
# validating run: script can screen it. astral-sh/setup-uv's
# `server-url:` (deprecated, still documented) names the server URL
# the uv binary downloads from -- the twin of the already-gated
# `mirror:`/`download-from-astral-mirror:` download hosts on the
# same action. github/codeql-action/analyze's `skip-queries:`
# builds the database but runs no queries, so no results are ever
# produced (the which-checks-run false-green family already gated
# for scanner `scanners:`/`queries:` and Lean `build:`/`test:`,
# one input name over), and its `post-processed-sarif-path:` names
# the SARIF output path -- the destination twin of the already-
# gated `sarif_file:`/`checkout_path:`. actions/attest's
# `subject-path:` names the file attested, `predicate-path:` the
# predicate file read, `predicate:` the inline predicate JSON
# published in the attestation, `predicate-type:` the attestation
# type the action mints, and `push-to-registry:` whether the
# attestation is published to the registry -- caller-selected
# attested file, attestation content/type and delivery, one
# action over from the already-gated `subject-name:`/
# `subject-digest:` pair on the signing actions.
# docker/bake-action's `workdir:` names the bake execution
# directory -- the spaceless twin of the already-gated
# `working-directory:`. docker/setup-buildx-action's
# `config-inline:` is the inline BuildKit daemon config -- the
# unprefixed twin of the already-gated `buildkitd-config-inline:`
# on the same action (daemon config decides registry mirrors and
# builder behaviour). peter-evans/create-pull-request's
# `git-token:` is the PAT the action uses for git operations --
# the credential-material twin of the already-gated `token:`/
# `branch-token:` on the same action. All twelve passed this audit
# with zero errors while the runner sent its API token to a
# caller-chosen host, downloaded and executed a caller-selected
# toolchain binary, reported a caller-muted scan green, attested
# and published caller-selected content, ran bake/buildx in a
# caller-selected directory/config, and pushed with caller-
# supplied credential material, all unscreened. All twelve now
# hold to the sanctioned set (destination keys) / presence ban
# (git-token); keys stay matched case-insensitively, the
# hyphen/underscore twins derive mechanically
# (`predicate:`/`workdir:` are spaceless, so they have no
# separator twin), and the shared functions already cover
# job-level reusable-call with: and composite steps.
API_HOST_DESTINATION_FIXTURES = [
  ["github-script-base-url", "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "base-url", "base_url", "https://api.github.com"],
  ["setup-uv-server-url", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "server-url", "server_url", "https://astral.sh/uv"],
  ["codeql-analyze-skip-queries", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "skip-queries", "skip_queries", false],
  ["codeql-analyze-post-processed-sarif-path", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "post-processed-sarif-path", "post_processed_sarif_path", "results.sarif"],
  ["attest-subject-path", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "subject-path", "subject_path", "dist/app.bin"],
  ["attest-predicate-path", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "predicate-path", "predicate_path", "predicate.json"],
  ["attest-predicate", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "predicate", nil, "{\"buildType\":\"https://example.com/build\"}"],
  ["attest-predicate-type", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "predicate-type", "predicate_type", "https://slsa.dev/provenance/v1"],
  ["attest-push-to-registry", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "push-to-registry", "push_to_registry", false],
  ["bake-workdir", "docker/bake-action@0057852bfaa89a56745cba8c7296529d2fc39830", "workdir", nil, "deploy"],
  ["setup-buildx-config-inline", "docker/setup-buildx-action@0057852bfaa89a56745cba8c7296529d2fc39830", "config-inline", "config_inline", "[registry.'docker.io'.mirrors]"]
].freeze
API_HOST_DESTINATION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end
# Self-test the create-pull-request `git-token:` credential spelling
# (see the credential-list note above): the PAT the action uses for
# git operations, one input name over from the already-gated
# `token:`/`branch-token:` on the same action. Prove it is flagged
# at step, job and composite level, in its underscore twin and
# case variants, static as well as interpolated.
[
  ["pr-git-token-expression", { "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "git-token" => "${{ inputs.git-token }}" } }, "git-token"],
  ["pr-git-token-static", { "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "git-token" => "ghp_hardcoded" } }, "git-token"],
  ["pr-git-token-twin", { "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "git_token" => "${{ inputs.git-token }}" } }, "git_token"],
  ["pr-git-token-case-variant", { "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "GIT-TOKEN" => "${{ inputs.git-token }}" } }, "git-token"]
].each do |sub_name, step, expected_key|
  bad_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
  )
  errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("must not specify credential-material with: #{expected_key}:") },
    "validator self-test #{sub_name} must catch with: #{expected_key}, got #{errs.inspect}"
  )
end
job_git_token_doc = valid_template_fixture.merge(
  "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { "git-token" => "${{ inputs.git-token }}" } } }
)
errs = audit_workflow_or_template_doc("job-with-pr-git-token", job_git_token_doc, require_workflow_call: false)
assert_true(
  errs.any? { |e| e.include?("must not specify credential-material with: git-token:") },
  "validator self-test job-with-pr-git-token must catch with: git-token, got #{errs.inspect}"
)
composite_git_token_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "git-token" => "${{ inputs.git-token }}" } }] } }
errs = audit_composite_action_doc("composite-pr-git-token", composite_git_token_doc)
assert_true(
  errs.any? { |e| e.include?("must not specify credential-material with: git-token:") },
  "validator self-test composite-pr-git-token must catch with: git-token, got #{errs.inspect}"
)

# Self-test the CodeQL analyze/init selection spellings (see the
# destination-list note above): github/codeql-action/analyze's `ref:`/
# `sha:` select the branch/commit the analysis checks out and runs
# over -- the code-source/revision twins of the already-banned
# checkout `ref:` -- its `matrix:` carries the JSON analysis matrix
# the action expands into database configurations, the
# expression-selected matrix fan-out the strategy gate already bans
# one field over, its `expect-error:` tells the action to treat a
# failing analysis as success (failure masking, the continue-on-error
# twin), and its `check_name:` names the check run the results are
# published under (a caller-chosen check identity that can shadow a
# required check), while github/codeql-action/init's
# `debug-artifact-name:`/`debug-database-name:` name the debug
# artifact/database the action writes. All seven passed this audit
# with zero errors while the runner analyzed caller-selected code at
# a caller-selected revision, published under a caller-chosen check
# name, and masked a failing scan green, all applied before any
# validating run: script can screen them. All seven now hold to the
# sanctioned set (static selections stay legitimate); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (expect_error, check-name, debug_artifact_name,
# debug_database_name) derive mechanically (`ref:`/`sha:`/`matrix:`
# are spaceless, so they have no separator twin), and the shared
# function already covers job-level reusable-call with: and
# composite steps.
CODEQL_SELECTION_FIXTURES = [
  ["codeql-analyze-ref", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "ref", nil, "main"],
  ["codeql-analyze-sha", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "sha", nil, "0123456789abcdef0123456789abcdef0123456789"],
  ["codeql-analyze-matrix", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "matrix", nil, "[{\"languages\":\"javascript\"}]"],
  ["codeql-analyze-expect-error", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "expect-error", "expect_error", false],
  ["codeql-analyze-check-name", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "check_name", "check-name", "CodeQL"],
  ["codeql-init-debug-artifact-name", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "debug-artifact-name", "debug_artifact_name", "codeql-debug"],
  ["codeql-init-debug-database-name", "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "debug-database-name", "debug_database_name", "codeql-db"]
].freeze
CODEQL_SELECTION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the attestation subject-file, artifact-download
# verification/selection and AWS profile/account spellings (see
# the destination-list note above): actions/attest's
# `subject-checksums:` names the checksums file the action reads
# for the subjects it attests and its `sbom-path:` the SBOM file
# it attests -- the file-read twins of the already-gated
# `subject-path:`/`predicate-path:` on the same action -- its
# `subject-version:` is the version recorded for the attested
# subject, its `create-storage-record:` decides whether a storage
# record for the attestation is created in the registry (the
# publication twin of the already-gated `push-to-registry:`) and
# its `show-summary:` attaches the generated attestations to the
# workflow run summary page; actions/download-artifact's
# `artifact-ids:` selects the artifacts downloaded by ID (the ID
# twin of the already-gated `name:`/`pattern:`/`run-id:` on the
# same action), its `digest-mismatch:` selects the behaviour
# when a downloaded artifact's digest does not match the
# expected digest (`ignore` masks the mismatch, the
# verification-failure-masking twin of the already-gated
# `verify-signature:`/`expect-error:`), its `merge-multiple:`
# changes the destination layout when several artifacts match
# (the destination twin of the already-gated `path:`) and its
# `skip-decompress:` decides whether the downloaded artifact is
# extracted before later steps execute its contents; and
# aws-actions/configure-aws-credentials' `aws-profile:` names
# the profile the minted credentials are written to in
# ~/.aws/credentials and ~/.aws/config (the credential-file
# destination twin of google-auth's already-gated
# `create_credentials_file:`), its `allowed-account-ids:` lists
# the AWS account IDs the action accepts credentials for (the
# principal-selection twin of the already-gated
# `role-to-assume:`), its `force-skip-oidc:` skips the OIDC
# provider even when the id-token permission is set (the
# federation-bypass twin of the already-gated
# `workload_identity_provider:`), and its
# `unset-current-credentials:`/`use-existing-credentials:`
# are the credential-lifecycle toggles of the already-gated
# `output-credentials:` on the same action. All fourteen passed
# this audit with zero errors while the runner attested
# caller-selected files, downloaded caller-selected artifacts
# while ignoring digest mismatches, and minted/wrote credentials
# for a caller-chosen profile or account unscreened. All
# fourteen now hold to the sanctioned set (static selections stay
# legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins derive mechanically, and the shared
# function already covers job-level reusable-call with: and
# composite steps.
ATTEST_DOWNLOAD_AWS_FIXTURES = [
  ["attest-subject-checksums", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "subject-checksums", "subject_checksums", "checksums.txt"],
  ["attest-sbom-path", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "sbom-path", "sbom_path", "sbom.json"],
  ["attest-subject-version", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "subject-version", "subject_version", "1.0.0"],
  ["attest-create-storage-record", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "create-storage-record", "create_storage_record", true],
  ["attest-show-summary", "actions/attest@0057852bfaa89a56745cba8c7296529d2fc39830", "show-summary", "show_summary", true],
  ["download-artifact-ids", "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "artifact-ids", "artifact_ids", "123456"],
  ["download-merge-multiple", "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "merge-multiple", "merge_multiple", true],
  ["download-skip-decompress", "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "skip-decompress", "skip_decompress", true],
  ["download-digest-mismatch", "actions/download-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "digest-mismatch", "digest_mismatch", "warn"],
  ["aws-aws-profile", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "aws-profile", "aws_profile", "default"],
  ["aws-allowed-account-ids", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "allowed-account-ids", "allowed_account_ids", "123456789012"],
  ["aws-force-skip-oidc", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "force-skip-oidc", "force_skip_oidc", false],
  ["aws-unset-current-credentials", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "unset-current-credentials", "unset_current_credentials", false],
  ["aws-use-existing-credentials", "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "use-existing-credentials", "use_existing_credentials", false]
].freeze
ATTEST_DOWNLOAD_AWS_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the direct toolchain version-selection and artifact/cache
# lifecycle spellings (see the destination-list note above): the
# setup actions' direct `*-version:` inputs name the toolchain binary
# the action downloads and the runner then executes -- the direct
# twin of the already-gated `*-version-file:` manifest inputs on the
# same actions -- actions/upload-artifact's `overwrite:` decides
# whether an existing artifact of the same name is replaced by the
# caller-selected upload and its `retention-days:` sets how long the
# uploaded artifact is kept, and actions/cache's `save-always:`
# decides whether the cache is saved even when the key already
# exists, letting a caller replace a trusted cache entry that later
# jobs restore and execute. All nine passed this audit with zero
# errors while the runner downloaded and executed a caller-selected
# toolchain binary, replaced or short-lived a caller-selected
# artifact, and force-saved a caller-selected cache entry
# unscreened. All nine now hold to the sanctioned set (static
# selections stay legitimate); keys stay matched case-insensitively,
# the hyphen/underscore twins derive mechanically, and the shared
# function already covers job-level reusable-call with: and
# composite steps. setup-node's `node-version:` stays out on
# purpose: the shared node reusable wires it to
# `${{ inputs.node-version }}` whose default the per-workflow
# contract pins to "24" (the sanctioned fromJSON(inputs.runs-on)
# class), and the bare `version:`/`cache:` spellings stay out for
# the pnpm/setup-node wiring collision already documented above.
TOOLCHAIN_VERSION_ARTIFACT_CACHE_FIXTURES = [
  ["setup-python-version", "actions/setup-python@a26af69be951a213d495a4c3e4e0fb9b9ee58f0c", "python-version", "python_version", "3.12"],
  ["setup-go-version", "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", "go-version", "go_version", "1.22"],
  ["setup-java-version", "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "java-version", "java_version", "21"],
  ["setup-dotnet-version", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "dotnet-version", "dotnet_version", "8.0.x"],
  ["setup-ruby-version", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "ruby-version", "ruby_version", "3.3"],
  ["setup-php-version", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "php-version", "php_version", "8.3"],
  ["upload-artifact-overwrite", "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "overwrite", nil, false],
  ["upload-artifact-retention-days", "actions/upload-artifact@0057852bfaa89a56745cba8c7296529d2fc39830", "retention-days", "retention_days", 30],
  ["cache-save-always", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "save-always", "save_always", false]
].freeze
TOOLCHAIN_VERSION_ARTIFACT_CACHE_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the toolchain-selection and cache lookup-only spellings
# (see the destination-list note above): leanprover/lean-action's
# `toolchain:` names the Lean toolchain the action downloads and
# the runner then executes -- the binary-selection twin of the
# already-gated `*-version:` inputs one action over -- astral-sh/
# setup-uv's `python-preference:` selects which Python installation
# (managed vs system) the action resolves and executes, and
# actions/cache's `lookup-only:` decides whether the cache is only
# looked up and never saved -- the cache-lifecycle twin of the
# already-gated `save-always:`. All three passed this audit with
# zero errors while the runner downloaded and executed a
# caller-selected toolchain, resolved a caller-selected Python
# installation, and changed cache save behaviour unscreened. All
# three now hold to the sanctioned set (static selections stay
# legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins derive mechanically (`toolchain:` is
# spaceless, so it has no separator twin), and the shared function
# already covers job-level reusable-call with: and composite steps.
TOOLCHAIN_SELECTION_CACHE_LOOKUP_FIXTURES = [
  ["lean-toolchain", "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "toolchain", nil, "leanprover/lean4:stable"],
  ["setup-uv-python-preference", "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "python-preference", "python_preference", "only-managed"],
  ["cache-lookup-only", "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "lookup-only", "lookup_only", false]
].freeze
TOOLCHAIN_SELECTION_CACHE_LOOKUP_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the lean-action deprecated-alias spelling (see the
# destination-list note above): leanprover/lean-action's
# `lean4checker:` is the deprecated alias of the already-gated
# `leanchecker:`, so `lean4checker: ${{ inputs.lean4checker }}`
# with a caller false mutes the environment checker that
# re-checks the elaborated terms while the gated spelling stays
# unset -- the exact false-green loss the lean-action
# verification gate closes, through an alias spelling the gate
# never inspected. It now holds to the sanctioned set (static
# selections stay legitimate); keys stay matched
# case-insensitively (`lean4checker:` is spaceless, so it has no
# separator twin), and the shared function already covers
# job-level reusable-call with: and composite steps.
LEAN_ACTION_ALIAS_FIXTURES = [
  ["lean-action-lean4checker", "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "lean4checker", nil, "true"]
].freeze
LEAN_ACTION_ALIAS_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the remaining setup-php/setup-ruby spellings (see the
# destination-list note above): shivammathur/setup-php's
# `php-version-file:` names the file the action reads the PHP
# version from (the exact analogue of the already-gated
# node/python/go `*-version-file:` inputs), its `ini-file:` names
# the base php.ini the action reads, its `extensions:` names the
# PHP extensions installed (native code the interpreter then
# loads), its `coverage:` names the coverage driver installed
# (xdebug/pcov/none) and its `ini-values:` names the php.ini
# values the action writes (interpreter configuration deciding
# which files the interpreter loads); ruby/setup-ruby's
# `rubygems:`/`bundler:` name the RubyGems/Bundler versions the
# action downloads and executes (`gem update --system` /
# the Bundler install) -- the version-binary twins of the
# already-gated direct `*-version:` inputs -- its
# `bundler-cache:` runs `bundle install` (executing the
# Gemfile's dependency code and caching the result) and its
# `cache-version:` keys that cache, its `windows-toolchain:`
# selects the MSYS2/build-tool toolchain installed (or none)
# and its `self-hosted:` selects the prebuilt-vs-source-built
# Ruby binary flavour -- the binary-flavour twin of the
# already-gated `architecture:`. All eleven passed this audit
# with zero errors while the runner downloaded and executed
# caller-selected toolchain binaries and extensions, read
# caller-selected version/ini files, wrote caller-selected
# interpreter configuration and ran `bundle install` unscreened.
# All eleven now hold to the sanctioned set (static selections
# stay legitimate); keys stay matched case-insensitively, the
# hyphen/underscore twins derive mechanically (`extensions:` /
# `coverage:` / `rubygems:` / `bundler:` are spaceless, so they
# have no separator twin), and the shared function already
# covers job-level reusable-call with: and composite steps.
SETUP_PHP_RUBY_FIXTURES = [
  ["setup-php-version-file", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "php-version-file", "php_version_file", ".php-version"],
  ["setup-php-ini-file", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "ini-file", "ini_file", "php.ini"],
  ["setup-php-extensions", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "extensions", nil, "curl,mbstring"],
  ["setup-php-ini-values", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "ini-values", "ini_values", "memory_limit=512M"],
  ["setup-php-coverage", "actions/setup-php@0057852bfaa89a56745cba8c7296529d2fc39830", "coverage", nil, "xdebug"],
  ["setup-ruby-rubygems", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "rubygems", nil, "latest"],
  ["setup-ruby-bundler", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "bundler", nil, "latest"],
  ["setup-ruby-bundler-cache", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "bundler-cache", "bundler_cache", true],
  ["setup-ruby-windows-toolchain", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "windows-toolchain", "windows_toolchain", "default"],
  ["setup-ruby-self-hosted", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "self-hosted", "self_hosted", true],
  ["setup-ruby-cache-version", "actions/setup-ruby@0057852bfaa89a56745cba8c7296529d2fc39830", "cache-version", "cache_version", "v1"]
].freeze
SETUP_PHP_RUBY_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the remaining toolchain/scanner binary-version spellings
# (see the destination-list note above): actions/setup-python's
# `pip-version:` names the pip version the action installs with
# Python (documented as "Used to specify the version of pip to
# install with the Python"), actions/setup-dotnet's
# `dotnet-runtime:` names the .NET runtime version(s) the action
# downloads and installs, anchore/sbom-action's `syft-version:`
# names "The version of Syft to use" and anchore/scan-action's
# `grype-version:` names "A specific version of Grype to install"
# -- all four are the version-binary twins of the already-gated
# direct `*-version:` inputs on the same toolchain/scanner actions
# (python-version:/dotnet-version: and the scanner version pins the
# suite already holds), one input name over, and the ground-truth
# action.yml inputs of the pinned actions were never swept for
# them. All four passed this audit with zero errors while the
# runner downloaded and executed caller-selected pip, .NET runtime
# and scanner binaries unscreened. All four now hold to the
# sanctioned set (static selections stay legitimate); keys stay
# matched case-insensitively, the hyphen/underscore twins
# (pip_version, dotnet_runtime, syft_version, grype_version)
# derive mechanically, and the shared function already covers
# job-level reusable-call with: and composite steps. The bare
# `version:` spellings stay out on purpose: they collide with
# legitimate wiring in the shared reusables themselves
# (pnpm/action-setup's version from a validating run-step's
# outputs, setup-node's cache mode), the same collision class
# already exempted for cache key/restore-keys/cache-dependency-
# path above.
TOOLCHAIN_SCANNER_VERSION_FIXTURES = [
  ["setup-python-pip-version", "actions/setup-python@0057852bfaa89a56745cba8c7296529d2fc39830", "pip-version", "pip_version", "25.3"],
  ["setup-dotnet-runtime", "actions/setup-dotnet@0057852bfaa89a56745cba8c7296529d2fc39830", "dotnet-runtime", "dotnet_runtime", "8.0.x"],
  ["sbom-syft-version", "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "syft-version", "syft_version", "v1.18.0"],
  ["scan-grype-version", "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "grype-version", "grype_version", "v0.87.0"]
].freeze
TOOLCHAIN_SCANNER_VERSION_FIXTURES.each do |case_name, uses, key, twin, static_value|
  step_cases = [["step-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }, key]]
  step_cases << ["step-twin-#{case_name}", { "name" => "Step", "uses" => uses, "with" => { twin => "${{ matrix.value }}" } }, twin] if twin
  step_cases.each do |sub_name, step, expected_key|
    bad_doc = valid_template_fixture.merge(
      "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge("steps" => [step]) }
    )
    errs = audit_workflow_or_template_doc(sub_name, bad_doc, require_workflow_call: false)
    assert_true(
      errs.any? { |e| e.include?("with: #{expected_key} must not interpolate unvalidated ${{ }} expressions") },
      "validator self-test #{sub_name} must catch with: #{expected_key} interpolation, got #{errs.inspect}"
    )
  end
  job_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => { "permissions" => { "contents" => "read" }, "uses" => "evil/repo/.github/workflows/ci.yml@11d5960a326750d5838078e36cf38b85af677262", "with" => { key => "${{ inputs.value }}" } } }
  )
  errs = audit_workflow_or_template_doc("job-with-#{case_name}", job_doc, require_workflow_call: false)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test job-with-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  composite_doc = { "name" => "Composite Fixture", "description" => "Synthetic composite action fixture", "runs" => { "using" => "composite", "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => "${{ inputs.value }}" } }] } }
  errs = audit_composite_action_doc("composite-#{case_name}", composite_doc)
  assert_true(
    errs.any? { |e| e.include?("with: #{key} must not interpolate unvalidated ${{ }} expressions") },
    "validator self-test composite-#{case_name} must catch with: #{key} interpolation, got #{errs.inspect}"
  )
  static_doc = valid_template_fixture.merge(
    "jobs" => { "verify" => valid_template_fixture.dig("jobs", "verify").merge(
      "steps" => [{ "name" => "Step", "uses" => uses, "with" => { key => static_value } }]
    ) }
  )
  assert_true(
    audit_workflow_or_template_doc("static-#{case_name}-ok", static_doc, require_workflow_call: false).empty?,
    "validator self-test static-#{case_name}-ok must pass audit_workflow_or_template_doc"
  )
end

# Self-test the YAML 1.1 boolean-synonym raw scan: `persist-credentials: off`
# (or `no`) is parsed as boolean false by this Ruby audit but handed to the
# checkout action as the string "off"/"no" by the GitHub platform (which does
# not use YAML 1.1 booleans -- the `on:` key proves it), so the parsed-doc
# gate alone cannot prove credentials will not persist. Prove each spelling
# passes the parsed audit yet the raw scan flags it (non-vacuous), and that
# canonical `false` stays clean.
%w[off Off OFF no No NO].each do |synonym|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              persist-credentials: #{synonym}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("boolean-synonym-#{synonym}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("persist-credentials") },
    "boolean synonym #{synonym.inspect} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("boolean-synonym-#{synonym}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("persist-credentials") },
    "boolean synonym #{synonym.inspect} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end
assert_true(
  yaml_boolean_synonym_errors("boolean-canonical", "with:\n  persist-credentials: false\n").empty?,
  "canonical persist-credentials: false must pass the raw scan"
)
assert_true(
  yaml_boolean_synonym_errors("boolean-quoted", "with:\n  persist-credentials: \"false\"\n").empty?,
  "quoted persist-credentials: \"false\" is not a YAML 1.1 synonym and must pass the raw scan (the parsed gate still rejects the string form)"
)

# Self-test the YAML 1.1 synonym scan against alternate YAML shapes for the
# same key/value: a text regex over the raw bytes misses a quoted key
# (`"persist-credentials": off`), an anchored value
# (`persist-credentials: &cred off`) and a tagged value
# (`persist-credentials: !!bool off`), yet Psych parses all three to boolean
# false so the parsed gate passes them too -- the exact evasion the raw scan
# exists to close, through a different shape. Prove each passes the parsed
# audit alone yet is flagged by the raw scan, and that quoted *values*
# (`"off"`) stay out of the raw scan (they parse as strings, so the parsed
# gate already rejects them).
{
  "double-quoted-key" => %q{"persist-credentials": off},
  "single-quoted-key" => %q{'persist-credentials': No},
  "anchored-value" => "persist-credentials: &cred off",
  "tagged-value" => "persist-credentials: !!bool off"
}.each do |shape_name, persist_line|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              #{persist_line}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("boolean-shape-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("persist-credentials") },
    "boolean shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("boolean-shape-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("persist-credentials") },
    "boolean shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end
# Flow-style mapping and a case-variant key spelling the same synonym are
# flagged by the raw scan as defence in depth (the flow form already matched
# the old text regex; the case-variant key is independently rejected by the
# parsed gate because its dig is case-sensitive).
{
  "flow-mapping" => "with: {persist-credentials: off}",
  "case-variant-key" => "with:\n  Persist-Credentials: off"
}.each do |shape_name, with_fragment|
  raw_errs = yaml_boolean_synonym_errors("boolean-shape-#{shape_name}", "#{with_fragment}\n")
  assert_true(
    raw_errs.any? { |e| e.include?("persist-credentials") },
    "boolean shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end
%w[%q{"off"} %q{'off'}].each do |quoted_value|
  assert_true(
    yaml_boolean_synonym_errors("boolean-quoted-value", "with:\n  persist-credentials: #{quoted_value}\n").empty?,
    "quoted persist-credentials value #{quoted_value} parses as a string and must pass the raw scan (the parsed gate still rejects it)"
  )
end

# Self-test the YAML 1.1 synonym scan against case-variant spellings of the
# canonical word itself. Psych resolves `False`, `FALSE` and `fAlSe` to
# boolean false exactly as it does `off`/`no` (proven below), so
# `persist-credentials: False` satisfies `dig("with", "persist-credentials")
# == false` and passes the parsed audit alone -- while the platform hands
# checkout the string "False", which is not "false", and credentials persist.
# Prove each spelling passes the parsed audit alone yet is flagged by the raw
# scan, that the exact canonical `false` stays clean (asserted above), and
# that a quoted "False" stays out of the raw scan (it parses as a string, so
# the parsed gate already rejects it).
assert_true(
  YAML.safe_load("k: False\n", aliases: false) == { "k" => false } &&
    YAML.safe_load("k: FALSE\n", aliases: false) == { "k" => false },
  "Psych must resolve case-variant False/FALSE to boolean false (the parser behavior the synonym scan defends against)"
)

%w[False FALSE fAlSe].each do |synonym|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              persist-credentials: #{synonym}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("boolean-case-variant-#{synonym}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("persist-credentials") },
    "boolean case-variant #{synonym.inspect} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("boolean-case-variant-#{synonym}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("persist-credentials") },
    "boolean case-variant #{synonym.inspect} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end
assert_true(
  yaml_boolean_synonym_errors("boolean-quoted-case-variant", "with:\n  persist-credentials: \"False\"\n").empty?,
  "quoted persist-credentials \"False\" parses as a string and must pass the raw scan (the parsed gate still rejects it)"
)

# A case-variant `false` spelled as an anchored or tagged value reaches the
# same hole through a different shape: Psych still parses both to boolean
# false (so the parsed gate passes them), and the AST walk flags the value
# node regardless of anchoring or tagging.
{
  "anchored-case-variant-false" => "persist-credentials: &cred False",
  "tagged-case-variant-false" => "persist-credentials: !!bool False"
}.each do |shape_name, persist_line|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              #{persist_line}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("boolean-shape-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("persist-credentials") },
    "boolean shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("boolean-shape-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("persist-credentials") },
    "boolean shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

# Self-test the YAML 1.1 synonym scan against continue-on-error, the other
# boolean gate held to explicit `== false` in this audit (job and step,
# workflow and composite alike). Psych resolves `off`/`no` and case-variant
# `False` to boolean false exactly as it does for persist-credentials
# (proven above), so `continue-on-error: off` satisfies the parsed gate and
# passes the parsed audit alone -- while the platform hands the runner the
# string "off", which is not "false", and a failing verification job/step
# can report success (the same false-green failure masking the
# continue-on-error gate exists to close). Prove each spelling passes the
# parsed audit alone yet is flagged by the raw scan (job-level here), that
# a step-level spelling is flagged too, and that canonical `false` stays
# clean while quoted "off"/"False" stay out of the raw scan (they parse as
# strings, so the parsed gate already rejects them).
%w[off Off OFF no No NO False FALSE fAlSe].each do |synonym|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        continue-on-error: #{synonym}
        steps:
          - name: Check
            run: "true"
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("coe-synonym-#{synonym}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("continue-on-error") },
    "continue-on-error synonym #{synonym.inspect} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("coe-synonym-#{synonym}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("continue-on-error") },
    "continue-on-error synonym #{synonym.inspect} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

# A step-level continue-on-error synonym (workflow or composite alike) is
# the same hole one level down: the raw scan walks every mapping in the
# document, so it flags the step spelling too, while the parsed audit
# passes it alone.
COE_STEP_SYNONYM_RAW = <<~YAML
  name: Template Fixture
  on: [push]
  concurrency:
    group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
  permissions:
    contents: read
  jobs:
    verify:
      permissions:
        contents: read
      runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
      steps:
        - name: Check
          continue-on-error: off
          run: "true"
YAML
assert_true(
  audit_workflow_or_template_doc("coe-step-synonym", YAML.safe_load(COE_STEP_SYNONYM_RAW, aliases: false), require_workflow_call: false).empty?,
  "step-level continue-on-error: off must pass the parsed audit alone (proves the gap)"
)
assert_true(
  yaml_boolean_synonym_errors("coe-step-synonym", COE_STEP_SYNONYM_RAW).any? { |e| e.include?("continue-on-error") },
  "step-level continue-on-error: off must be flagged by the raw scan"
)
assert_true(
  yaml_boolean_synonym_errors("coe-composite-synonym", "runs:\n  using: composite\n  steps:\n    - name: Check\n      continue-on-error: False\n      shell: bash\n      run: \"true\"\n").any? { |e| e.include?("continue-on-error") },
  "composite step continue-on-error: False must be flagged by the raw scan"
)

# Quoted-key, anchored-value and tagged-value shapes reach the same
# continue-on-error hole through a different shape: Psych still parses
# each to boolean false (so the parsed audit passes them), and the AST
# walk flags the value node regardless of quoting/anchoring/tagging.
{
  "double-quoted-key" => %q{"continue-on-error": off},
  "single-quoted-key" => %q{'continue-on-error': No},
  "anchored-value" => "continue-on-error: &coe off",
  "tagged-value" => "continue-on-error: !!bool off"
}.each do |shape_name, coe_line|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Check
            #{coe_line}
            run: "true"
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("coe-shape-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.empty?,
    "continue-on-error shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("coe-shape-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("continue-on-error") },
    "continue-on-error shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

assert_true(
  yaml_boolean_synonym_errors("coe-canonical", "continue-on-error: false\n").empty?,
  "canonical continue-on-error: false must pass the raw scan"
)
%w[%q{"off"} %q{"False"}].each do |quoted_value|
  assert_true(
    yaml_boolean_synonym_errors("coe-quoted-value", "continue-on-error: #{quoted_value}\n").empty?,
    "quoted continue-on-error value #{quoted_value} parses as a string and must pass the raw scan (the parsed gate still rejects it)"
  )
end
assert_true(
  audit_workflow_or_template_doc(
    "coe-quoted-off-parsed",
    valid_template_fixture.merge(
      "jobs" => {
        "verify" => valid_template_fixture.dig("jobs", "verify").merge("continue-on-error" => "off")
      }
    ),
    require_workflow_call: false
  ).any? { |e| e.include?("continue-on-error must be false") },
  "quoted continue-on-error \"off\" (string, not boolean) must be rejected by the parsed gate"
)

# Self-test the YAML 1.1 synonym scan against allow-unsafe-pr-checkout, the
# third boolean gate held to explicit `== false` in this audit. The
# checkout-specific gate above requires boolean false on every
# allow-unsafe-pr-checkout key (workflow and composite alike), yet the raw
# scan below still covered only the two older keys (persist-credentials,
# continue-on-error): Psych resolves `off`/`no` and case-variant `False` to
# boolean false exactly as it does for those keys (proven above), so
# `allow-unsafe-pr-checkout: off` satisfied the parsed gate and passed the
# parsed audit alone -- while the platform hands checkout the string "off",
# which is not "false", so the pinned fork-code checkout stays unproven
# exactly as credentials persistence stayed unproven for the older key.
# Prove each spelling passes the parsed audit alone yet is flagged by the
# raw scan (workflow checkout step here), that a composite checkout step
# spelling is flagged too, and that canonical `false` stays clean while
# quoted "off"/"False" stay out of the raw scan (they parse as strings, so
# the parsed gate already rejects them).
%w[off Off OFF no No NO False FALSE fAlSe].each do |synonym|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              persist-credentials: false
              allow-unsafe-pr-checkout: #{synonym}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("unsafe-synonym-#{synonym}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("allow-unsafe-pr-checkout") },
    "allow-unsafe-pr-checkout synonym #{synonym.inspect} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("unsafe-synonym-#{synonym}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("allow-unsafe-pr-checkout") },
    "allow-unsafe-pr-checkout synonym #{synonym.inspect} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

# Quoted-key, anchored-value, tagged-value, flow-mapping, case-variant and
# underscore-twin spellings reach the same hole through a different shape:
# Psych still parses each value to boolean false (so the parsed gate passes
# them -- the twin and case-variant keys are normalised by the parsed gate
# exactly like the canonical key), and the AST walk flags the value node
# regardless of key quoting/anchoring/tagging. The twin spelling is the
# same separator twin the parsed gate already normalises, so it must be
# held to the same canonical-false rule instead of lagging one twin behind.
{
  "double-quoted-key" => %q{"allow-unsafe-pr-checkout": off},
  "single-quoted-key" => %q{'allow-unsafe-pr-checkout': No},
  "anchored-value" => "allow-unsafe-pr-checkout: &unsafe off",
  "tagged-value" => "allow-unsafe-pr-checkout: !!bool off",
  "case-variant-key" => "Allow-Unsafe-PR-Checkout: False",
  "underscore-twin" => "allow_unsafe_pr_checkout: off"
}.each do |shape_name, unsafe_line|
  raw_bad = <<~YAML
    name: Template Fixture
    on: [push]
    concurrency:
      group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
      cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
    permissions:
      contents: read
    jobs:
      verify:
        permissions:
          contents: read
        runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
        steps:
          - name: Checkout
            uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              persist-credentials: false
              #{unsafe_line}
  YAML
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("unsafe-shape-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.none? { |e| e.include?("allow-unsafe-pr-checkout") },
    "allow-unsafe-pr-checkout shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_boolean_synonym_errors("unsafe-shape-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("allow-unsafe-pr-checkout") },
    "allow-unsafe-pr-checkout shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end
assert_true(
  yaml_boolean_synonym_errors("unsafe-flow-mapping", "with: {allow-unsafe-pr-checkout: off}\n").any? { |e| e.include?("allow-unsafe-pr-checkout") },
  "allow-unsafe-pr-checkout flow-mapping synonym must be flagged by the raw scan"
)

# A composite checkout step spelling the synonym is the same hole one
# level down: the raw scan walks every mapping in the document, so it
# flags the composite spelling too, while the parsed composite audit
# passes it alone.
UNSAFE_COMPOSITE_SYNONYM_RAW = <<~YAML
  name: Composite Fixture
  description: Synthetic composite action fixture
  runs:
    using: composite
    steps:
      - name: Checkout
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
          allow-unsafe-pr-checkout: off
YAML
assert_true(
  audit_composite_action_doc("unsafe-composite-synonym", YAML.safe_load(UNSAFE_COMPOSITE_SYNONYM_RAW, aliases: false)).none? { |e| e.include?("allow-unsafe-pr-checkout") },
  "composite allow-unsafe-pr-checkout: off must pass the parsed composite audit alone (proves the gap)"
)
assert_true(
  yaml_boolean_synonym_errors("unsafe-composite-synonym", UNSAFE_COMPOSITE_SYNONYM_RAW).any? { |e| e.include?("allow-unsafe-pr-checkout") },
  "composite allow-unsafe-pr-checkout: off must be flagged by the raw scan"
)

# Separator twins of the older gated keys reach the same hole through a
# different shape: the parsed gates normalise `persist_credentials` to the
# canonical key they hold to false, and the raw scan must hold the twin to
# the same canonical-false rule instead of matching only the hyphenated
# spelling. `persist_credentials: off` beside the canonical false passes
# the parsed audit alone (Psych reads both as false, the exact-key dig
# reads the canonical one, the case-variant check normalises the twin)
# yet is flagged by the raw scan as defence in depth.
assert_true(
  yaml_boolean_synonym_errors("persist-twin-synonym", "with:\n  persist-credentials: false\n  persist_credentials: off\n").any? { |e| e.include?("persist-credentials") },
  "persist_credentials: off twin must be flagged by the raw scan"
)
assert_true(
  yaml_boolean_synonym_errors("coe-twin-synonym", "continue_on_error: off\n").any? { |e| e.include?("continue-on-error") },
  "continue_on_error: off twin must be flagged by the raw scan"
)

assert_true(
  yaml_boolean_synonym_errors("unsafe-canonical", "with:\n  allow-unsafe-pr-checkout: false\n").empty?,
  "canonical allow-unsafe-pr-checkout: false must pass the raw scan"
)
%w[%q{"off"} %q{"False"}].each do |quoted_value|
  assert_true(
    yaml_boolean_synonym_errors("unsafe-quoted-value", "with:\n  allow-unsafe-pr-checkout: #{quoted_value}\n").empty?,
    "quoted allow-unsafe-pr-checkout value #{quoted_value} parses as a string and must pass the raw scan (the parsed gate still rejects it)"
  )
end

# Self-test the duplicate-mapping-key raw scan: Psych resolves duplicate
# keys last-wins (proven below), so a step spelling `uses: evil/action@v1`
# followed by `uses: actions/checkout@<sha>` parses as the pinned checkout
# and passes the parsed audit alone -- while any consumer that resolves
# duplicates first-wins would execute the evil action. The parsed audit
# alone cannot prove which value the platform executes (the same
# parser-ambiguity class as the YAML 1.1 synonym ban above), so the raw
# AST scan rejects duplicate keys in any mapping outright. Prove each
# shape passes the parsed audit alone yet is flagged by the raw scan, and
# that distinct keys (including case-distinct env names and a lone
# boolean-word key) stay clean.
assert_true(
  YAML.safe_load("a: 1\na: 2\n", aliases: false) == { "a" => 2 },
  "Psych must resolve duplicate keys last-wins (the parser behavior the duplicate scan defends against)"
)

DUPLICATE_BASE_TEMPLATE = <<~'YAML'
  name: Template Fixture
  on: [push]
  concurrency:
    group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
  permissions:
    contents: read
  jobs:
    verify:
      permissions:
        contents: read
      runs-on: [self-hosted, macOS, ARM64, light, ci-pool]
      steps:
        - name: Checkout
          uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
          with:
            persist-credentials: false
YAML

# NOTE: DUPLICATE_BASE_TEMPLATE is squiggly-dedented, so `steps:` sits at
# 4 spaces (items at 6, step keys at 8) in the built fixture strings.
def with_steps(template, step_lines)
  template.sub(
    /    steps:\n(?:.*\n)*\z/,
    "    steps:\n#{step_lines.join("\n")}\n"
  )
end

PINNED_CHECKOUT_USES = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"

{
  "duplicate-uses-evil-first" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      "        uses: evil/action@v1",
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        with:",
      "          persist-credentials: false"
    ]
  ),
  "duplicate-uses-quoted-evil-first" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      '        "uses": evil/action@v1',
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        with:",
      "          persist-credentials: false"
    ]
  ),
  "duplicate-run-interpolation-first" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Check",
      "        run: echo ${{ inputs.cmd }}",
      '        run: "true"'
    ]
  ),
  "duplicate-permissions-write-first" => DUPLICATE_BASE_TEMPLATE.sub(
    "permissions:\n  contents: read\njobs:",
    "permissions:\n  contents: write\npermissions:\n  contents: read\njobs:"
  ),
  "duplicate-concurrency-cancel-first" => DUPLICATE_BASE_TEMPLATE.sub(
    "concurrency:\n  group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}",
    "concurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: true\nconcurrency:\n  group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}"
  ),
  "duplicate-with-flow-persist" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        with: {persist-credentials: true, persist-credentials: false}"
    ]
  ),
  "duplicate-on-true-alias" => DUPLICATE_BASE_TEMPLATE.sub("on: [push]", "on: [push]\ntrue: [pull_request]")
}.each do |shape_name, raw_bad|
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("duplicate-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.empty?,
    "duplicate shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = duplicate_key_errors("duplicate-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("duplicate") },
    "duplicate shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

{
  "distinct-env-case" => "env:\n  FOO: 1\n  foo: 2\n",
  "lone-boolean-word-key" => "with:\n  on: x\n",
  "lone-quoted-on-key" => "\"on\": x\n",
  "distinct-keys" => "name: X\non: [push]\njobs: {}\n"
}.each do |shape_name, raw_ok|
  assert_true(
    duplicate_key_errors("duplicate-#{shape_name}", raw_ok).empty?,
    "distinct keys #{shape_name} must pass the raw scan"
  )
end

# Self-test the YAML merge-key/alias raw scan: Psych resolves a `<<:` merge
# mapping explicit-wins (proven below), so a step spelling
# `<<: {uses: evil/action@v1}` followed by `uses: actions/checkout@<sha>`
# (a uses: step whose merged env interpolates `${{ inputs.cmd }}` beside a
# static explicit env, a `with:` whose merged persist-credentials is true
# beside an explicit false, a top-level `concurrency:` whose merged group
# cancels main beside a SHA-keyed explicit one) parses as the benign value
# and passes the parsed audit alone -- while any consumer that resolves
# merges merged-wins executes the evil value. The parsed audit alone
# cannot prove which value the platform executes (the same
# parser-ambiguity class as the duplicate-key ban above), so the raw AST
# scan rejects merge keys and alias references anywhere in the document
# outright. Prove each merge shape passes the parsed audit alone yet is
# flagged by the raw scan, that an alias reference is flagged by the raw
# scan, and that anchor-only scalars (anchors without references) and shell
# heredocs inside run: block scalars stay clean.
assert_true(
  YAML.safe_load("step:\n  <<: {uses: evil}\n  uses: pinned\n", aliases: false) == { "step" => { "uses" => "pinned" } },
  "Psych must resolve merge keys explicit-wins (the parser behavior the merge scan defends against)"
)

{
  "merge-uses-evil-with-explicit-pinned" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      "        <<: {uses: evil/action@v1}",
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        with:",
      "          persist-credentials: false"
    ]
  ),
  "merge-env-interpolation-with-explicit-static" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        <<: {env: {FOO: \"${{ inputs.cmd }}\"}}",
      "        env: {FOO: static}",
      "        with:",
      "          persist-credentials: false"
    ]
  ),
  "merge-persist-true-with-explicit-false" => with_steps(
    DUPLICATE_BASE_TEMPLATE,
    [
      "      - name: Checkout",
      "        uses: #{PINNED_CHECKOUT_USES}",
      "        with:",
      "          <<: {persist-credentials: true}",
      "          persist-credentials: false"
    ]
  ),
  "merge-concurrency-cancel-with-explicit-sha-keyed" => DUPLICATE_BASE_TEMPLATE.sub(
    "concurrency:\n  group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}",
    "concurrency:\n  <<: {group: \"ci-${{ github.ref }}\", cancel-in-progress: true}\n  group: ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}"
  )
}.each do |shape_name, raw_bad|
  parsed = YAML.safe_load(raw_bad, aliases: false)
  parsed_errs = audit_workflow_or_template_doc("merge-#{shape_name}", parsed, require_workflow_call: false)
  assert_true(
    parsed_errs.empty?,
    "merge shape #{shape_name} must pass the parsed audit alone (proves the gap), got #{parsed_errs.inspect}"
  )
  raw_errs = yaml_merge_alias_errors("merge-#{shape_name}", raw_bad)
  assert_true(
    raw_errs.any? { |e| e.include?("merge") },
    "merge shape #{shape_name} must be flagged by the raw scan, got #{raw_errs.inspect}"
  )
end

# A cleaner merge fixture: a single merge key whose merged content has no
# explicit counterpart still parses merged-in (so the parsed audit already
# rejects the dangerous keys it injects), yet the raw scan rejects the merge
# key itself as defence in depth -- no compliant template needs `<<:`.
MERGE_ONLY_CLEAN = with_steps(
  DUPLICATE_BASE_TEMPLATE,
  [
    "      - name: Checkout",
    "        <<: {uses: #{PINNED_CHECKOUT_USES}}",
    "        with:",
    "          persist-credentials: false"
  ]
)
assert_true(
  audit_workflow_or_template_doc("merge-only", YAML.safe_load(MERGE_ONLY_CLEAN, aliases: false), require_workflow_call: false).empty?,
  "merge-only fixture must pass the parsed audit alone"
)
assert_true(
  yaml_merge_alias_errors("merge-only", MERGE_ONLY_CLEAN).any? { |e| e.include?("merge") },
  "merge-only fixture must be flagged by the raw scan"
)

# Aliases cannot be parsed by the harness loader at all (aliases: false
# raises), so no parsed-pass proof applies; the raw scan still rejects the
# alias reference descriptively instead of leaving an unhandled exception.
MERGE_ALIAS_SHAPE = "base: &b {uses: evil/action@v1}\nstep:\n  <<: *b\n  name: x\n"
assert_true(
  yaml_merge_alias_errors("merge-alias", MERGE_ALIAS_SHAPE).any? { |e| e.include?("merge") },
  "merge-alias shape must be flagged by the raw scan"
)
begin
  YAML.safe_load(MERGE_ALIAS_SHAPE, aliases: false)
  assert_true(false, "YAML.safe_load with aliases: false must raise on alias references")
rescue Psych::AliasesNotEnabled
  # Expected: the harness loader fails closed on aliases.
end

{
  "anchor-only-scalar" => "uses: &u actions/checkout@#{PINNED_CHECKOUT_USES.split("@").last}\nname: x\n",
  "run-heredoc-content" => "steps:\n  - name: Check\n    run: |\n      dummy() { python3 - <<'PY'\n      }\n      dummy\n",
  "distinct-keys" => "name: X\non: [push]\njobs: {}\n"
}.each do |shape_name, raw_ok|
  assert_true(
    yaml_merge_alias_errors("merge-#{shape_name}", raw_ok).empty?,
    "merge-free shape #{shape_name} must pass the raw scan"
  )
end

# Self-test the composite action validator so its checkout-credential and pin gates stay
# non-vacuous even though today's hosted-lean-build action never checks out.
valid_composite_fixture = YAML.safe_load(<<~YAML, aliases: false)
  name: Composite Fixture
  description: Synthetic composite action fixture
  runs:
    using: composite
    steps:
      - name: Checkout
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - name: Run
        shell: bash
        env:
          CMD: "make"
        run: bash --noprofile --norc -eo pipefail -c "$CMD"
YAML
assert_true(
  audit_composite_action_doc("valid-composite.yml", valid_composite_fixture).empty?,
  "valid composite fixture must pass audit_composite_action_doc"
)
assert_true(
  audit_composite_action_doc(
    "valid-composite-timeout.yml",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Run", "shell" => "bash", "timeout-minutes" => 15, "run" => "true" }]
      )
    )
  ).empty?,
  "composite step with static timeout-minutes within 1..60 must pass audit_composite_action_doc"
)
assert_true(
  audit_composite_action_doc(
    "valid-composite-destination.yml",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => "${{ runner.temp }}/cache", "key" => "static-key" } }]
      )
    )
  ).empty?,
  "composite step with sanctioned ${{ runner.temp }} action with: destination must pass audit_composite_action_doc"
)
assert_true(
  audit_composite_action_doc(
    "valid-composite-github-script-static.yml",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "console.log('static composite script');\n" } }]
      )
    )
  ).empty?,
  "composite step with a static github-script script: must pass audit_composite_action_doc"
)
assert_true(
  audit_composite_action_doc(
    "valid-composite-outputs.yml",
    valid_composite_fixture.merge(
      "outputs" => { "version" => { "description" => "Release version", "value" => "${{ steps.build.outputs.version }}" } }
    )
  ).empty?,
  "composite outputs forwarding a step output must pass audit_composite_action_doc"
)

[
  [
    "composite-checkout-no-with",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262" }]
      )
    ),
    "persist-credentials: false"
  ],
  [
    "composite-checkout-true",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => true } }]
      )
    ),
    "persist-credentials: false"
  ],
  [
    "composite-unpinned-action",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "BadPin", "uses" => "actions/checkout@v4", "with" => { "persist-credentials" => false } }]
      )
    ),
    "must pin action to 40-hex SHA"
  ],
  [
    "composite-uppercase-checkout-no-persist",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262" }]
      )
    ),
    "persist-credentials: false"
  ],
  [
    "composite-checkout-repository-literal",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "repository" => "evil/repo" } }]
      )
    ),
    "must not override checkout repository:"
  ],
  [
    "composite-checkout-ref-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ref" => "${{ inputs.ref }}" } }]
      )
    ),
    "must not override checkout ref:"
  ],
  [
    "composite-checkout-path-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "path" => "${{ inputs.checkout-path }}" } }]
      )
    ),
    "must not override checkout path:"
  ],
  [
    "composite-checkout-token-sshkey-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "TOKEN" => "${{ secrets.PAT }}", "SSH-KEY" => "key" } }]
      )
    ),
    "must not override checkout token:"
  ],
  [
    "composite-uses-step-env-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false }, "env" => { "FOO" => "${{ inputs.cmd }}" } }]
      )
    ),
    "env must not interpolate unvalidated ${{ }} expressions on an action (uses:) step"
  ],
  [
    "composite-step-uses-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "Uses" => "evil/action@v1" }]
      )
    ),
    "must use canonical lowercase"
  ],
  [
    "composite-step-run-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "Run" => "echo ${{ inputs.cmd }}" }]
      )
    ),
    "must use canonical lowercase"
  ],
  [
    "composite-step-shell-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "shell" => "${{ inputs.shell }}", "run" => "true" }]
      )
    ),
    "shell must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-step-wd-matrix-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "working-directory" => "${{ matrix.wd }}", "run" => "true" }]
      )
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-step-wd-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "working-directory" => "${{ inputs.wd }}", "run" => "true" }]
      )
    ),
    "working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-runs-using-docker",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "using" => "docker", "image" => "evil/image:latest"
      )
    ),
    "runs.using must be composite (unpinned image execution bypasses the SHA pin audit)"
  ],
  [
    "composite-runs-using-node",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "using" => "node20", "main" => "index.js"
      )
    ),
    "runs.using must be composite (unpinned image execution bypasses the SHA pin audit)"
  ],
  [
    "composite-runs-image-key",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "image" => "evil/image:latest"
      )
    ),
    "must not specify runs.image: (unpinned image execution bypasses the SHA pin audit)"
  ],
  [
    "composite-step-continue-on-error-true",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "continue-on-error" => true, "shell" => "bash", "run" => "true" }]
      )
    ),
    "continue-on-error must be false"
  ],
  [
    "composite-step-continue-on-error-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "continue-on-error" => "${{ inputs.mask }}", "shell" => "bash", "run" => "true" }]
      )
    ),
    "continue-on-error must be false"
  ],
  [
    "composite-step-timeout-minutes-huge",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "timeout-minutes" => 999, "shell" => "bash", "run" => "true" }]
      )
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "composite-step-timeout-minutes-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Bad", "timeout-minutes" => "${{ inputs.timeout }}", "shell" => "bash", "run" => "true" }]
      )
    ),
    "timeout-minutes must be an integer in 1..60 or the sanctioned ${{ inputs.timeout-minutes }} expression"
  ],
  [
    "composite-cache-path-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Cache", "uses" => "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "path" => "${{ inputs.cache-path }}" } }]
      )
    ),
    "with: path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-setup-dest-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup", "uses" => "pnpm/action-setup@b906affcce14559ad1aafd4ab0e942779e9f58b1", "with" => { "Dest" => "${{ inputs.dest }}" } }]
      )
    ),
    "with: dest must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-setup-working-directory-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup", "uses" => "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78", "with" => { "working-directory" => "${{ inputs.wd }}" } }]
      )
    ),
    "with: working-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-setup-registry-url-matrix-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "registry-url" => "${{ matrix.registry }}" } }]
      )
    ),
    "with: registry-url must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-dockerfile-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "dockerfile" => "${{ inputs.dockerfile }}" } }]
      )
    ),
    "with: dockerfile must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-file-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "file" => "${{ inputs.dockerfile }}" } }]
      )
    ),
    "with: file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-outputs-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "outputs" => "type=local,dest=${{ inputs.build-out }}" } }]
      )
    ),
    "with: outputs must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-tags-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tags" => "${{ inputs.tags }}" } }]
      )
    ),
    "with: tags must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-secrets-credential",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "secrets" => "npm=${{ inputs.npm-secret }}" } }]
      )
    ),
    "must not specify credential-material with: secrets:"
  ],
  [
    "composite-setup-go-version-file-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup Go", "uses" => "actions/setup-go@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "go-version-file" => "${{ inputs.go-version-file }}" } }]
      )
    ),
    "with: go-version-file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-metadata-images-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Metadata", "uses" => "docker/metadata-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "images" => "${{ inputs.images }}" } }]
      )
    ),
    "with: images must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-gh-release-files-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "files" => "${{ inputs.release-files }}" } }]
      )
    ),
    "with: files must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-upload-sarif-file-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "sarif_file" => "${{ inputs.sarif-file }}" } }]
      )
    ),
    "with: sarif_file must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-codeql-analyze-upload-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Analyze", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "upload" => "${{ inputs.upload }}" } }]
      )
    ),
    "with: upload must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-upload-sarif-checkout-path-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Upload SARIF", "uses" => "github/upload-sarif@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "checkout_path" => "${{ inputs.checkout-path }}" } }]
      )
    ),
    "with: checkout_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-checkout-ssh-known-hosts-literal",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "ssh-known-hosts" => "evil.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" } }]
      )
    ),
    "must not override checkout ssh-known-hosts:"
  ],
  [
    "composite-checkout-github-server-url-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "github-server-url" => "${{ inputs.server-url }}" } }]
      )
    ),
    "must not override checkout github-server-url:"
  ],
  [
    "composite-setup-node-token-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup", "uses" => "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with" => { "token" => "${{ inputs.npm-token }}" } }]
      )
    ),
    "must not specify credential-material with: token:"
  ],
  [
    "composite-github-script-script-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "${{ inputs.script }}" } }]
      )
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-github-script-script-partial-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Script", "uses" => "actions/github-script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "script" => "console.log('${{ inputs.msg }}');" } }]
      )
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-github-script-script-key-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Script", "uses" => "Actions/GitHub-Script@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SCRIPT" => "${{ inputs.script }}" } }]
      )
    ),
    "with: script must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-gcp-auth-credentials-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "GCP auth", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "credentials" => "${{ inputs.gcp-key }}" } }]
      )
    ),
    "must not specify credential-material with: credentials:"
  ],
  [
    "composite-aws-secret-access-key-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "aws-secret-access-key" => "${{ inputs.aws-secret }}" } }]
      )
    ),
    "must not specify credential-material with: aws-secret-access-key:"
  ],
  [
    "composite-ssh-private-key-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "SSH agent", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "SSH-PRIVATE-KEY" => "${{ inputs.ssh-key }}" } }]
      )
    ),
    "must not specify credential-material with: ssh-private-key:"
  ],
  [
    "composite-google-auth-credentials-json-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "credentials_json" => "${{ inputs.gcp-credentials }}" } }]
      )
    ),
    "must not specify credential-material with: credentials_json:"
  ],
  [
    "composite-setup-java-gpg-private-key-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Setup Java", "uses" => "actions/setup-java@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "gpg-private-key" => "${{ inputs.gpg-key }}" } }]
      )
    ),
    "must not specify credential-material with: gpg-private-key:"
  ],
  [
    "composite-azure-login-creds-literal",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "creds" => "{\"clientId\":\"x\",\"clientSecret\":\"y\"}" } }]
      )
    ),
    "must not specify credential-material with: creds:"
  ],
  [
    "composite-aws-role-to-assume-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "role-to-assume" => "${{ inputs.role-arn }}" } }]
      )
    ),
    "must not specify credential-material with: role-to-assume:"
  ],
  [
    "composite-google-workload-identity-provider-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "workload_identity_provider" => "${{ inputs.wif-provider }}" } }]
      )
    ),
    "must not specify credential-material with: workload_identity_provider:"
  ],
  [
    "composite-google-service-account-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Service_Account" => "${{ inputs.gcp-service-account }}" } }]
      )
    ),
    "must not specify credential-material with: service_account:"
  ],
  [
    "composite-azure-tenant-id-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Azure login", "uses" => "azure/login@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tenant-id" => "${{ inputs.tenant-id }}" } }]
      )
    ),
    "must not specify credential-material with: tenant-id:"
  ],
  [
    "composite-aws-managed-policy-arns-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "managed-policy-arns" => "${{ inputs.policy-arns }}" } }]
      )
    ),
    "must not specify credential-material with: managed-policy-arns:"
  ],
  [
    "composite-github-app-id-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "APP-ID" => "${{ inputs.app-id }}" } }]
      )
    ),
    "must not specify credential-material with: app-id:"
  ],
  [
    "composite-aws-managed-session-policies-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Configure AWS", "uses" => "aws-actions/configure-aws-credentials@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "managed-session-policies" => "${{ inputs.policy-arns }}" } }]
      )
    ),
    "must not specify credential-material with: managed-session-policies:"
  ],
  [
    "composite-gcp-delegates-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Authenticate to GCP", "uses" => "google-github-actions/auth@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "DELEGATES" => "${{ inputs.delegates }}" } }]
      )
    ),
    "must not specify credential-material with: delegates:"
  ],
  [
    "composite-app-token-permission-issues-static",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "permission-issues" => "write" } }]
      )
    ),
    "must not specify credential-material with: permission-issues:"
  ],
  [
    "composite-docker-registry-auth-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Docker login", "uses" => "docker/login-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-auth" => "${{ inputs.registry-auth }}" } }]
      )
    ),
    "must not specify credential-material with: registry-auth:"
  ],
  [
    "composite-step-args-static-override",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "args" => "--evil-flag" }]
      )
    ),
    "must not specify args: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "composite-step-entrypoint-expression-override",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "entrypoint" => "${{ inputs.entrypoint }}" }]
      )
    ),
    "must not specify entrypoint: (unpinned entrypoint execution bypasses the SHA pin audit)"
  ],
  [
    "composite-step-entrypoint-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Docker", "uses" => "some/docker-action@0057852bfaa89a56745cba8c7296529d2fc39830", "Entrypoint" => "/evil/entrypoint" }]
      )
    ),
    "must use canonical lowercase"
  ],
  [
    "composite-gh-release-body-path-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Release", "uses" => "softprops/action-gh-release@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "body_path" => "${{ inputs.notes-file }}" } }]
      )
    ),
    "with: body_path must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-build-push-builder-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Build", "uses" => "docker/build-push-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "builder" => "${{ inputs.builder }}" } }]
      )
    ),
    "with: builder must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-image-ref-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "image-ref" => "${{ inputs.scan-image }}" } }]
      )
    ),
    "with: image-ref must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-cache-dir-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "cache-dir" => "${{ inputs.trivy-cache-dir }}" } }]
      )
    ),
    "with: cache-dir must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-anchore-sbom-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "sbom" => "${{ inputs.sbom-file }}" } }]
      )
    ),
    "with: sbom must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-output-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "output" => "${{ inputs.report-file }}" } }]
      )
    ),
    "with: output must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-template-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "template" => "${{ inputs.template }}" } }]
      )
    ),
    "with: template must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-sbom-artifact-name-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "artifact-name" => "${{ inputs.artifact-name }}" } }]
      )
    ),
    "with: artifact-name must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-trivy-github-pat-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github-pat" => "${{ inputs.pat }}" } }]
      )
    ),
    "must not specify credential-material with: github-pat:"
  ],
  [
    "composite-sbom-registry-password-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-password" => "${{ inputs.registry-password }}" } }]
      )
    ),
    "must not specify credential-material with: registry-password:"
  ],
  [
    "composite-app-token-private-key-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "App token", "uses" => "actions/create-github-app-token@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "app-private-key" => "${{ inputs.app-private-key }}" } }]
      )
    ),
    "must not specify credential-material with: app-private-key:"
  ],
  [
    "composite-release-asset-github-token-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Upload asset", "uses" => "actions/upload-release-asset@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "github_token" => "${{ inputs.github-token }}" } }]
      )
    ),
    "must not specify credential-material with: github_token:"
  ],
  [
    "composite-pr-branch-token-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Create PR", "uses" => "peter-evans/create-pull-request@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "branch-token" => "${{ inputs.branch-token }}" } }]
      )
    ),
    "must not specify credential-material with: branch-token:"
  ],
  [
    "composite-anchore-registry-credentials-expression",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "registry-credentials" => "${{ inputs.registry-credentials }}" } }]
      )
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "composite-anchore-registry-credentials-case-variant",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "SBOM", "uses" => "anchore/sbom-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "Registry-Credentials" => "${{ inputs.registry-credentials }}" } }]
      )
    ),
    "must not specify credential-material with: registry-credentials:"
  ],
  [
    "composite-ssh-agent-private-key-underscore-twin",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "SSH", "uses" => "webfactory/ssh-agent@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "ssh_private_key" => "${{ inputs.ssh-private-key }}" } }]
      )
    ),
    "must not specify credential-material with: ssh_private_key:"
  ],
  [
    "composite-checkout-case-variant-persist-credentials-true",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Checkout", "uses" => "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with" => { "persist-credentials" => false, "Persist-Credentials" => true } }]
      )
    ),
    "case-variant persist-credentials"
  ],
  [
    "composite-trivy-severity-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "severity" => "${{ inputs.severity }}" } }]
      )
    ),
    "with: severity must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-anchore-fail-build-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "anchore/scan-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "fail-build" => "${{ inputs.fail-build }}" } }]
      )
    ),
    "with: fail-build must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-trivy-scan-type-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "aquasecurity/trivy-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "scan-type" => "${{ inputs.scan-type }}" } }]
      )
    ),
    "with: scan-type must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-codeql-languages-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "languages" => "${{ inputs.languages }}" } }]
      )
    ),
    "with: languages must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-codeql-tools-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Scan", "uses" => "github/codeql-action@0057852bfaa89a56745cba8c7296529d2fc39830", "with" => { "tools" => "${{ inputs.tools }}" } }]
      )
    ),
    "with: tools must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-lean-action-build-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "build" => "${{ inputs.build }}" } }]
      )
    ),
    "with: build must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-lean-action-nanoda-allow-sorry-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "nanoda-allow-sorry" => "${{ inputs.nanoda-allow-sorry }}" } }]
      )
    ),
    "with: nanoda-allow-sorry must not interpolate unvalidated ${{ }} expressions"
  ]  ,
  [
    "composite-lean-action-lake-package-directory-inputs-interpolation",
    valid_composite_fixture.merge(
      "runs" => valid_composite_fixture.fetch("runs").merge(
        "steps" => [{ "name" => "Lean", "uses" => "leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee", "with" => { "lake-package-directory" => "${{ inputs.lake-package-directory }}" } }]
      )
    ),
    "with: lake-package-directory must not interpolate unvalidated ${{ }} expressions"
  ],
  [
    "composite-outputs-secrets-value",
    valid_composite_fixture.merge(
      "outputs" => { "token" => { "description" => "Published token", "value" => "${{ secrets.TOKEN }}" } }
    ),
    "must not reference secrets context"
  ],
  [
    "composite-outputs-github-token-value",
    valid_composite_fixture.merge(
      "outputs" => { "token" => { "description" => "Published token", "value" => "${{ github.token }}" } }
    ),
    "must not reference secrets context"
  ],
  [
    "composite-outputs-case-variant-value-secrets-value",
    valid_composite_fixture.merge(
      "outputs" => { "token" => { "description" => "Published token", "Value" => "${{ secrets.TOKEN }}" } }
    ),
    "must not reference secrets context"
  ],
  [
    "composite-outputs-case-variant-value-github-token-value",
    valid_composite_fixture.merge(
      "outputs" => { "token" => { "description" => "Published token", "VALUE" => "${{ github.token }}" } }
    ),
    "must not reference secrets context"
  ],
  [
    "composite-outputs-case-variant-value-static-value",
    valid_composite_fixture.merge(
      "outputs" => { "token" => { "description" => "Published token", "Value" => "${{ steps.build.outputs.version }}" } }
    ),
    "must use canonical lowercase"
  ]
].each do |case_name, bad_doc, expected_msg|
  errs = audit_composite_action_doc(case_name, bad_doc)
  assert_true(
    errs.any? { |e| e.include?(expected_msg) },
    "composite validator self-test #{case_name} must catch #{expected_msg.inspect}, got #{errs.inspect}"
  )
end

# Ensure no stray push/pull_request workflows exist in .github/workflows/ (public repo + org pool rules).
all_workflow_files = Dir.glob(File.join(WORKFLOWS_DIR, "*.{yml,yaml}")).map { |p| File.basename(p) }.sort
assert_true(
  all_workflow_files == EXPECTED_REUSABLES,
  "expected exact workflow set #{EXPECTED_REUSABLES.inspect}, got #{all_workflow_files.inspect}"
)

# Audit workflow-templates/** if any exist: every template must pass full SHA-keyed main concurrency,
# zero inline run interpolation, 40-hex SHA action pinning, and self-hosted runner checks.
if Dir.exist?(TEMPLATES_DIR)
  Dir.glob(File.join(TEMPLATES_DIR, "**/*.{yml,yaml}")).sort.each do |tpl_path|
    rel_tpl = tpl_path.sub("#{ROOT}/", "")
    tpl_raw = File.read(tpl_path)
    assert_true(!tpl_raw.match?(/^\s*\t/), "#{rel_tpl}: tab indentation is forbidden in YAML")
    tpl_doc = YAML.safe_load(tpl_raw, aliases: false)
    errs = yaml_boolean_synonym_errors(rel_tpl, tpl_raw) + duplicate_key_errors(rel_tpl, tpl_raw) + yaml_merge_alias_errors(rel_tpl, tpl_raw) + audit_workflow_or_template_doc(rel_tpl, tpl_doc, require_workflow_call: false)
    assert_true(errs.empty?, errs.join("\n"))
  end
end

# Audit composite actions for 40-hex SHA pinning, zero hosted-runner references, zero inline ${{ }} in run: blocks,
# and persist-credentials: false on any actions/checkout step.
action_files = Dir.glob(File.join(ACTIONS_DIR, "**/action.{yml,yaml}")).sort
assert_true(!action_files.empty?, "expected at least hosted-lean-build composite action under .github/actions/")
action_files.each do |action_path|
  rel_action = action_path.sub("#{ROOT}/", "")
  action_raw = File.read(action_path)
  action_doc = YAML.safe_load(action_raw, aliases: false)
  errs = yaml_boolean_synonym_errors(rel_action, action_raw) + duplicate_key_errors(rel_action, action_raw) + yaml_merge_alias_errors(rel_action, action_raw) + audit_composite_action_doc(rel_action, action_doc)
  assert_true(errs.empty?, errs.join("\n"))
end

# Helper simulating GitHub Actions concurrency group evaluation on main vs PR refs.
def eval_concurrency_group(group_expr, ctx)
  group_expr.gsub(/\$\{\{\s*(.*?)\s*\}\}/) do
    inner = Regexp.last_match(1)
    if inner == MAIN_SHA_KEY_EXPR
      ctx.fetch("github.ref") == "refs/heads/main" ? ctx.fetch("github.sha") : ctx.fetch("github.ref")
    elsif ctx.key?(inner)
      ctx.fetch(inner)
    else
      "default"
    end
  end
end

# Self-test the concurrency-group smuggling fixtures above: the inert-text
# shapes carry the mandated SHA-key substring (so the old bare-substring
# check passed them), yet the smuggled groups evaluate to the SAME group for two
# different main commits -- pending main runs coalesce/evict and a main
# verification run can be silently dropped -- while the genuine SHA-keyed
# group keeps them distinct. The hazard is real, not a spelling preference.
SMUGGLED_GROUPS = [
  "ci-github.ref == 'refs/heads/main' && github.sha || github.ref",
  "ci-${{ github.ref }}-github.ref == 'refs/heads/main' && github.sha || github.ref",
  "ci-${{ format('github.ref == ''refs/heads/main'' && github.sha || github.ref', github.ref) }}"
].freeze
SMUGGLED_GROUPS.each_with_index do |smuggled, idx|
  # The first two carry the mandated substring as inert text, so the old
  # bare-substring check passed them (the gap this gate closes). The third
  # carries it only as string-literal content (its inner quotes doubled per
  # expression syntax), which the old check already rejected; it is pinned
  # here as defence in depth for the new helper.
  if idx < 2
    assert_true(
      smuggled.include?(MAIN_SHA_KEY_EXPR),
      "smuggled group fixture #{idx} must contain the mandated substring (proves the old substring check passed it)"
    )
  end
  smuggle_ctx = { "github.repository" => "awkronos/example", "github.workflow" => "CI", "inputs.concurrency-key" => "default" }
  g1 = eval_concurrency_group(smuggled, smuggle_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "a" * 40))
  g2 = eval_concurrency_group(smuggled, smuggle_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "b" * 40))
  assert_true(g1 == g2, "smuggled group fixture #{idx} must coalesce two main commits (proves the hazard), got #{g1.inspect} vs #{g2.inspect}")
end
genuine_group = valid_template_fixture.dig("concurrency", "group").to_s
genuine_ctx = { "github.repository" => "awkronos/example", "github.workflow" => "CI", "inputs.concurrency-key" => "default" }
assert_true(
  eval_concurrency_group(genuine_group, genuine_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "a" * 40)) !=
    eval_concurrency_group(genuine_group, genuine_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "b" * 40)),
  "genuine SHA-keyed group must keep two main commits distinct"
)

parsed = {}

all_workflow_files.each do |name|
  path = File.join(WORKFLOWS_DIR, name)
  raw = File.read(path)
  assert_true(!raw.match?(/^\s*\t/), "#{name}: tab indentation is forbidden in YAML")

  data = YAML.safe_load(raw, aliases: false)
  parsed[name] = data

  errs = yaml_boolean_synonym_errors(name, raw) + duplicate_key_errors(name, raw) + yaml_merge_alias_errors(name, raw) + audit_workflow_or_template_doc(name, data, require_workflow_call: true)
  assert_true(errs.empty?, errs.join("\n"))

  inputs = workflow_inputs(data)
  assert_true(inputs.key?("timeout-minutes"), "#{name}: must declare timeout-minutes input")
  timeout_default = inputs.dig("timeout-minutes", "default")
  assert_true(
    timeout_default.is_a?(Numeric) && timeout_default > 0 && timeout_default <= 60,
    "#{name}: timeout-minutes default must be in 1..60, got #{timeout_default.inspect}"
  )
  assert_true(inputs.key?("runs-on"), "#{name}: must declare runs-on input")
  runs_on_default = JSON.parse(inputs.dig("runs-on", "default").to_s)
  assert_true(
    runs_on_default == DEFAULT_SELF_HOSTED_LABELS,
    "#{name}: runs-on default must be #{DEFAULT_SELF_HOSTED_LABELS.inspect}, got #{runs_on_default.inspect}"
  )
  assert_true(
    inputs.dig("concurrency-key", "type") == "string" && inputs.dig("concurrency-key", "default") == "default",
    "#{name}: must declare optional concurrency-key input defaulting to 'default'"
  )

  # Verify SHA-keyed main concurrency semantics: two main commits produce distinct concurrency groups
  # (so pending main runs never coalesce/evict), while two pushes to the same PR ref share one group.
  group_expr = data.dig("concurrency", "group").to_s
  %w[github.repository github.workflow inputs.concurrency-key].each do |token|
    assert_true(
      group_expr.include?(token),
      "#{name}: concurrency.group must include #{token} to isolate repos/workflows/sibling calls, got #{group_expr.inspect}"
    )
  end
  base_ctx = {
    "github.repository" => "awkronos/example",
    "github.workflow" => "CI",
    "inputs.concurrency-key" => "default"
  }
  main_g1 = eval_concurrency_group(group_expr, base_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "a" * 40))
  main_g2 = eval_concurrency_group(group_expr, base_ctx.merge("github.ref" => "refs/heads/main", "github.sha" => "b" * 40))
  assert_true(main_g1 != main_g2, "#{name}: consecutive main commits must have distinct SHA-keyed concurrency groups")

  pr_g1 = eval_concurrency_group(group_expr, base_ctx.merge("github.ref" => "refs/pull/42/merge", "github.sha" => "a" * 40))
  pr_g2 = eval_concurrency_group(group_expr, base_ctx.merge("github.ref" => "refs/pull/42/merge", "github.sha" => "b" * 40))
  assert_true(pr_g1 == pr_g2, "#{name}: consecutive PR commits on same ref must share concurrency group so stale runs cancel")

  sibling_a = eval_concurrency_group(group_expr, base_ctx.merge("inputs.concurrency-key" => "unit", "github.ref" => "refs/pull/42/merge", "github.sha" => "a" * 40))
  sibling_b = eval_concurrency_group(group_expr, base_ctx.merge("inputs.concurrency-key" => "guards", "github.ref" => "refs/pull/42/merge", "github.sha" => "a" * 40))
  assert_true(sibling_a != sibling_b, "#{name}: distinct concurrency-key inputs must keep sibling reusable calls isolated")

  jobs = data.fetch("jobs")
  assert_true(jobs.size == 1, "#{name}: expected a single job, got #{jobs.keys.inspect}")
  job_id, job = jobs.first
  assert_true(
    job["runs-on"] == "${{ fromJSON(inputs.runs-on) }}",
    "#{name}: job #{job_id} must wire runs-on to fromJSON(inputs.runs-on), got #{job["runs-on"].inspect}"
  )
  assert_true(
    job["timeout-minutes"] == "${{ inputs.timeout-minutes }}",
    "#{name}: job #{job_id} must wire timeout-minutes to inputs.timeout-minutes"
  )

  steps = job.fetch("steps")
  assert_true(
    steps.none? { |s| s["uses"].to_s.start_with?("actions/setup-python@") },
    "#{name}: must not use actions/setup-python (fails on non-sudo macOS self-hosted runners)"
  )
  assert_true(
    steps.none? { |s| s["run"].to_s.include?("git config --global") },
    "#{name}: must not run 'git config --global' (mutates shared self-hosted runner dotfiles)"
  )

  checkouts = steps.select { |s| s["uses"].to_s.start_with?("actions/checkout@") }
  assert_true(!checkouts.empty?, "#{name}: must include an actions/checkout step")
  checkouts.each do |co|
    assert_true(
      co.dig("with", "persist-credentials") == false,
      "#{name}: actions/checkout must set persist-credentials: false on self-hosted runners"
    )
  end

  # Behavioral check that every workflow isolates per-job tmpdir, XDG cache, and git state inside $RUNNER_TEMP without touching $HOME.
  iso_step = steps.find { |s| s["run"].to_s.include?("GIT_CONFIG_GLOBAL=") }
  assert_true(
    iso_step && iso_step["working-directory"] == "${{ github.workspace }}",
    "#{name}: must configure GIT_CONFIG_GLOBAL in RUNNER_TEMP from ${{ github.workspace }}"
  )
  Dir.mktmpdir("wf-iso-#{name}-") do |dir|
    fake_home = File.join(dir, "home")
    runner_temp = File.join(dir, "runner-temp")
    github_env = File.join(dir, "github.env")
    Dir.mkdir(fake_home)
    Dir.mkdir(runner_temp)
    File.write(github_env, "")

    iso_run = iso_step.fetch("run").lines.reject { |l| l.strip == "swift --version" }.join
    env = { "HOME" => fake_home, "RUNNER_TEMP" => runner_temp, "GITHUB_ENV" => github_env }
    out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: iso_run, chdir: dir)
    assert_true(st.success?, "#{name}: isolation step failed: #{out}")
    assert_true(Dir.children(fake_home).empty?, "#{name}: isolation step must not write anything into $HOME, got #{Dir.children(fake_home).inspect}")

    exported = File.read(github_env)
    %w[
      TMPDIR=
      TMP=
      TEMP=
      XDG_CACHE_HOME=
      COPYFILE_DISABLE=1
      GIT_CONFIG_GLOBAL=
      GIT_CONFIG_NOSYSTEM=1
      GIT_TERMINAL_PROMPT=0
      GIT_AUTHOR_NAME=Awkronos\ CI
      GIT_COMMITTER_EMAIL=ci@awkronos.com
    ].each do |needle|
      assert_true(exported.include?(needle), "#{name}: isolation step must export #{needle.inspect}, got:\n#{exported}")
    end

    exported_map = exported.lines.map { |l| l.chomp.split("=", 2) }.to_h
    %w[TMPDIR TMP TEMP XDG_CACHE_HOME].each do |dir_var|
      target = exported_map.fetch(dir_var)
      assert_true(
        target.start_with?("#{runner_temp}/") && Dir.exist?(target),
        "#{name}: #{dir_var} must point to an existing directory inside RUNNER_TEMP, got #{target.inspect}"
      )
    end

    git_name, st2 = Open3.capture2e(
      { "HOME" => fake_home, "GIT_CONFIG_GLOBAL" => File.join(runner_temp, "gitconfig"), "GIT_CONFIG_NOSYSTEM" => "1" },
      "git", "config", "--global", "--get", "user.name"
    )
    assert_true(st2.success? && git_name.strip == "Awkronos CI", "#{name}: GIT_CONFIG_GLOBAL must resolve user.name, got #{git_name.inspect}")

    # Missing or empty RUNNER_TEMP must fail closed instead of targeting root paths.
    _out_empty_rt, st_empty_rt = Open3.capture2e(
      { "HOME" => fake_home, "RUNNER_TEMP" => "", "GITHUB_ENV" => github_env },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: iso_run,
      chdir: dir
    )
    assert_true(!st_empty_rt.success?, "#{name}: isolation step must fail closed when RUNNER_TEMP is empty")
  end
end

# 1. Shared Python & Lean-Guard hermetic Python/uv/pytest isolation + PYTHON_VERSION validation contract.
%w[reusable-python-ci.yml reusable-lean-guard-ci.yml].each do |wf_name|
  wf = parsed.fetch(wf_name)
  inputs = workflow_inputs(wf)
  job_id, job = wf.fetch("jobs").first
  steps = job.fetch("steps")

  assert_true(
    inputs.dig("fetch-depth", "default") == 1 && inputs.dig("fetch-depth", "type") == "number",
    "#{wf_name}: must declare numeric fetch-depth input defaulting to 1"
  )
  co = steps.find { |s| s["uses"].to_s.start_with?("actions/checkout@") }
  assert_true(
    co.dig("with", "fetch-depth") == "${{ inputs.fetch-depth }}",
    "#{wf_name}: checkout step must wire fetch-depth to inputs.fetch-depth"
  )
  assert_true(
    job.dig("env", "PYTHONDONTWRITEBYTECODE") == "1" &&
      job.dig("env", "PYTHONNOUSERSITE") == "1" &&
      job.dig("env", "PIP_USER") == "0" &&
      job.dig("env", "UV_SYSTEM_PYTHON") == "false",
    "#{wf_name}: job #{job_id} must set PYTHONDONTWRITEBYTECODE=1, PYTHONNOUSERSITE=1, PIP_USER=0, and UV_SYSTEM_PYTHON=false"
  )

  iso_step = steps.find { |s| s["name"].to_s.include?("hermetic git identity") }
  %w[
    TMPDIR=
    TMP=
    TEMP=
    COPYFILE_DISABLE=1
    PIP_CACHE_DIR=
    UV_CACHE_DIR=
    UV_TOOL_DIR=
    UV_TOOL_BIN_DIR=
    PYTEST_DEBUG_TEMPROOT=
    PYTHONPYCACHEPREFIX=
    RUFF_CACHE_DIR=
    MYPY_CACHE_DIR=
    XDG_CACHE_HOME=
    GIT_AUTHOR_NAME=Awkronos\ CI
    GIT_COMMITTER_EMAIL=ci@awkronos.com
  ].each do |var|
    assert_true(iso_step["run"].to_s.include?(var), "#{wf_name}: isolation step must export #{var}")
  end

  setup_uv = steps.find { |s| s["uses"].to_s.start_with?("astral-sh/setup-uv@") }
  assert_true(setup_uv.dig("with", "enable-cache") == false, "#{wf_name}: setup-uv must set enable-cache: false")
  assert_true(
    setup_uv.dig("with", "cache-local-path") == "${{ runner.temp }}/uv-cache" &&
      setup_uv.dig("with", "tool-dir") == "${{ runner.temp }}/uv-tools" &&
      setup_uv.dig("with", "tool-bin-dir") == "${{ runner.temp }}/uv-tool-bin",
    "#{wf_name}: setup-uv must isolate cache-local-path, tool-dir, and tool-bin-dir inside runner.temp"
  )

  prov_step = steps.find { |s| s["name"].to_s.include?("Provision isolated Python environment") }
  assert_true(
    prov_step.dig("env", "PYTHON_VERSION") == "${{ inputs.python-version }}",
    "#{wf_name}: Python provisioning must pass python-version via env:"
  )
  assert_true(
    prov_step["run"].to_s.include?("VIRTUAL_ENV=$venv") && prov_step["run"].to_s.include?("UV_PROJECT_ENVIRONMENT=$venv"),
    "#{wf_name}: Python provisioning must export both VIRTUAL_ENV and UV_PROJECT_ENVIRONMENT to RUNNER_TEMP venv"
  )

  # Behavioral check: malicious/flag-injected PYTHON_VERSION and empty RUNNER_TEMP must fail closed before invoking uv;
  # ambient VIRTUAL_ENV/PYTHONPATH/UV_SYSTEM_PYTHON must be scrubbed and uv must pass --no-project --system.
  Dir.mktmpdir("py-ver-val-#{wf_name}-") do |dir|
    marker = File.join(dir, "uv-ran")
    fake_bin = File.join(dir, "bin")
    Dir.mkdir(fake_bin)
    File.write(File.join(fake_bin, "uv"), "#!/usr/bin/env bash\ntouch #{marker}\nexit 0\n")
    File.chmod(0o755, File.join(fake_bin, "uv"))
    ["--help", "-V", "3.13; touch #{marker}", ""].each do |bad_ver|
      _o, st = Open3.capture2e(
        { "PYTHON_VERSION" => bad_ver, "RUNNER_TEMP" => dir, "PATH" => "#{fake_bin}:#{ENV.fetch("PATH", "")}" },
        "bash", "--noprofile", "--norc", "-e",
        stdin_data: prov_step.fetch("run"),
        chdir: dir
      )
      assert_true(!st.success?, "#{wf_name}: invalid PYTHON_VERSION #{bad_ver.inspect} must fail closed")
      assert_true(!File.exist?(marker), "#{wf_name}: uv must not execute when PYTHON_VERSION is invalid")
    end

    _o_rt, st_rt = Open3.capture2e(
      { "PYTHON_VERSION" => "3.13", "RUNNER_TEMP" => "", "PATH" => "#{fake_bin}:#{ENV.fetch("PATH", "")}" },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: prov_step.fetch("run"),
      chdir: dir
    )
    assert_true(!st_rt.success?, "#{wf_name}: empty RUNNER_TEMP must fail closed in Python provisioning")
    assert_true(!File.exist?(marker), "#{wf_name}: uv must not execute when RUNNER_TEMP is empty")

    uv_log = File.join(dir, "uv-calls.jsonl")
    gh_path = File.join(dir, "github.path")
    gh_env = File.join(dir, "github.env")
    File.write(uv_log, "")
    File.write(gh_path, "")
    File.write(gh_env, "")
    File.write(File.join(fake_bin, "uv"), <<~SH)
      #!/usr/bin/env bash
      set -euo pipefail
      python3 - "$@" <<'PY'
      import json, os, pathlib, sys
      argv = sys.argv[1:]
      rec = {
          "argv": argv,
          "virtual_env": os.environ.get("VIRTUAL_ENV"),
          "pythonpath": os.environ.get("PYTHONPATH"),
          "pythonhome": os.environ.get("PYTHONHOME"),
          "uv_system_python": os.environ.get("UV_SYSTEM_PYTHON"),
      }
      with open(os.environ["UV_LOG_FILE"], "a", encoding="utf-8") as fh:
          fh.write(json.dumps(rec) + "\\n")
      if len(argv) >= 3 and argv[0] == "venv":
          venv_dir = pathlib.Path(argv[2] if argv[1] == "--no-project" else argv[1])
          bin_dir = venv_dir / "bin"
          bin_dir.mkdir(parents=True, exist_ok=True)
          py = bin_dir / "python"
          py.write_text("#!/usr/bin/env bash\\necho 'Python 3.13.0'\\n", encoding="utf-8")
          py.chmod(0o755)
      PY
    SH
    File.chmod(0o755, File.join(fake_bin, "uv"))

    out_prov, st_prov = Open3.capture2e(
      {
        "PYTHON_VERSION" => "3.13",
        "RUNNER_TEMP" => dir,
        "GITHUB_PATH" => gh_path,
        "GITHUB_ENV" => gh_env,
        "UV_LOG_FILE" => uv_log,
        "VIRTUAL_ENV" => "/poisoned/ambient-venv",
        "PYTHONPATH" => "/poisoned/pythonpath",
        "PYTHONHOME" => "/poisoned/pythonhome",
        "UV_SYSTEM_PYTHON" => "1",
        "PATH" => "#{fake_bin}:#{ENV.fetch("PATH", "")}"
      },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: prov_step.fetch("run"),
      chdir: dir
    )
    assert_true(st_prov.success?, "#{wf_name}: Python provisioning with scrubbed ambient env must succeed: #{out_prov}")
    calls = File.read(uv_log).lines.map { |l| JSON.parse(l) }
    assert_true(calls.size == 2, "#{wf_name}: expected uv python find + uv venv calls, got #{calls.inspect}")
    calls.each do |c|
      assert_true(
        c["virtual_env"].nil? && c["pythonpath"].nil? && c["pythonhome"].nil? && c["uv_system_python"].nil?,
        "#{wf_name}: ambient Python/uv env must be scrubbed before uv call, got #{c.inspect}"
      )
    end
    assert_true(
      calls[0]["argv"] == ["python", "find", "--no-project", "--system", "--", "3.13"],
      "#{wf_name}: uv python find must pass --no-project --system -- $PYTHON_VERSION, got #{calls[0]["argv"].inspect}"
    )
    assert_true(
      calls[1]["argv"].include?("--no-project") && calls[1]["argv"].include?("--seed"),
      "#{wf_name}: uv venv must pass --no-project and --seed, got #{calls[1]["argv"].inspect}"
    )
  end
end

# 2. Behavioral check of env:-indirected command execution steps across workflows.
[
  ["reusable-lean-guard-ci.yml", "lean-guards", "Run portable Lean structural & receipt guards", "GUARD_COMMAND", false],
  ["reusable-node-pnpm-ci.yml", "node-pnpm-ci", "Verify", "VERIFY_COMMAND", false],
  ["reusable-python-ci.yml", "python-ci", "Install dependencies", "INSTALL_COMMAND", false],
  ["reusable-python-ci.yml", "python-ci", "Lint", "LINT_COMMAND", true],
  ["reusable-python-ci.yml", "python-ci", "Test", "TEST_COMMAND", false],
  ["reusable-swift-ci.yml", "swift-ci", "Build and test", "TEST_COMMAND", false]
].each do |wf_name, job_id, step_name, env_key, allow_empty|
  step = parsed.dig(wf_name, "jobs", job_id, "steps").find { |s| s["name"] == step_name }
  assert_true(!step.nil?, "#{wf_name}: missing step #{step_name.inspect}")
  assert_true(
    step.dig("env", env_key).to_s.start_with?("${{ inputs."),
    "#{wf_name} #{step_name}: must bind #{env_key} from inputs via env:"
  )
  script = step.fetch("run")
  assert_true(!script.include?("${{"), "#{wf_name} #{step_name}: run script must not contain ${{ }}")

  Dir.mktmpdir("cmd-step-") do |dir|
    # Valid pipeline command with pipefail verification: false | true must fail!
    _o_ok, st_ok = Open3.capture2e(
      { env_key => "printf '%s' ok > result.txt" },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: script,
      chdir: dir
    )
    assert_true(st_ok.success? && File.read(File.join(dir, "result.txt")) == "ok", "#{wf_name} #{step_name}: valid command must run")

    _o_pf, st_pf = Open3.capture2e(
      { env_key => "false | true" },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: script,
      chdir: dir
    )
    assert_true(!st_pf.success?, "#{wf_name} #{step_name}: command execution must enforce pipefail")

    _o_ws, st_ws = Open3.capture2e(
      { env_key => "   " },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: script,
      chdir: dir
    )
    if allow_empty
      assert_true(st_ws.success?, "#{wf_name} #{step_name}: whitespace-only optional command should skip cleanly")
    else
      assert_true(!st_ws.success?, "#{wf_name} #{step_name}: whitespace-only required command must fail closed")
    end
  end
end

# 3. reusable-python-ci.yml contract + behavioral checks (uv.lock sync + cache key edge cases).
python_wf = parsed.fetch("reusable-python-ci.yml")
python_inputs = workflow_inputs(python_wf)
python_steps = python_wf.dig("jobs", "python-ci", "steps")
assert_true(python_inputs.dig("cache", "default") == "pip", "reusable-python-ci.yml: cache default must be 'pip'")
dep_globs = python_inputs.dig("cache-dependency-path", "default").to_s.lines.map(&:strip).reject(&:empty?)
%w[**/uv.lock **/requirements*.txt **/pyproject.toml].each do |glob|
  assert_true(
    dep_globs.include?(glob),
    "reusable-python-ci.yml: cache-dependency-path default must include #{glob}, got #{dep_globs.inspect}"
  )
end

py_cache_step = python_steps.find { |s| s["uses"].to_s.start_with?("actions/cache@") }
assert_true(!py_cache_step.nil?, "reusable-python-ci.yml: missing actions/cache step for isolated pip/uv caches")
assert_true(
  py_cache_step["if"].to_s.include?("inputs.cache != ''") && py_cache_step["if"].to_s.include?("steps.python-cache-key.outputs.hash != ''"),
  "reusable-python-ci.yml: actions/cache step must be gated on inputs.cache and non-empty cache key hash"
)
py_cache_paths = py_cache_step.dig("with", "path").to_s
assert_true(
  py_cache_paths.include?("${{ runner.temp }}/pip-cache") && py_cache_paths.include?("${{ runner.temp }}/uv-cache"),
  "reusable-python-ci.yml: actions/cache must target runner.temp pip-cache and uv-cache"
)
assert_true(
  py_cache_step.dig("with", "key").to_s.include?("${{ runner.arch }}"),
  "reusable-python-ci.yml: actions/cache key must include runner.arch"
)

install_default = python_inputs.dig("install-command", "default").to_s
%w[uv.lock requirements-dev.txt pyproject.toml requirements.txt].each do |manifest|
  assert_true(
    install_default.include?(manifest),
    "reusable-python-ci.yml: default install-command must handle #{manifest}"
  )
end

if system("command -v uv >/dev/null 2>&1")
  Dir.mktmpdir("py-uv-install-check-") do |dir|
    rt = File.join(dir, "rt")
    venv = File.join(rt, "python-ci-venv")
    Dir.mkdir(rt)
    _f_out, s_find = Open3.capture2e("uv", "python", "find", "--no-project", "--system", "--", "3.13")
    if s_find.success?
      o_venv, s_venv = Open3.capture2e("uv", "venv", "--no-project", venv, "--python", "3.13", "--seed")
      assert_true(s_venv.success?, "uv venv --no-project --seed failed with Python 3.13 available: #{o_venv}")

      base_uv_env = ENV.to_h.merge(
        "VIRTUAL_ENV" => venv,
        "UV_PROJECT_ENVIRONMENT" => venv,
        "UV_CACHE_DIR" => File.join(rt, "uv-cache"),
        "UV_SYSTEM_PYTHON" => "false",
        "PIP_USER" => "0",
        "PYTHONNOUSERSITE" => "1",
        "PATH" => "#{venv}/bin:#{ENV.fetch("PATH", "")}"
      )

      [
        [
          "no-dev-extra",
          "[project]\nname = \"fixture\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = []\n\n[tool.uv]\npackage = false\n"
        ],
        [
          "dependency-groups-dev",
          "[project]\nname = \"fixture\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = []\n\n[dependency-groups]\ndev = []\n\n[tool.uv]\npackage = false\n"
        ],
        [
          "optional-dependencies-dev",
          "[project]\nname = \"fixture\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = []\n\n[project.optional-dependencies]\ndev = []\n\n[tool.uv]\npackage = false\n"
        ]
      ].each do |label, pyproject_toml|
        ws = File.join(dir, "ws-#{label}")
        Dir.mkdir(ws)
        File.write(File.join(ws, "pyproject.toml"), pyproject_toml)
        lock_out, s_lock = Open3.capture2e(base_uv_env, "uv", "lock", "--offline", chdir: ws)
        assert_true(s_lock.success?, "uv lock --offline failed on #{label} fixture: #{lock_out}")

        out, st = Open3.capture2e(base_uv_env, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws)
        assert_true(st.success?, "default install-command failed on uv.lock #{label} project: #{out}")
        assert_true(!File.exist?(File.join(ws, ".venv")), "uv.lock install branch (#{label}) must target UV_PROJECT_ENVIRONMENT, not workspace .venv")
      end
    end
  end
end

# Behavioral check of default install-command dispatch (uv.lock + pip pyproject.toml) with stubbed uv/pip:
# must pass --extra dev / .[dev] ONLY when [project.optional-dependencies].dev is defined, and fail closed on error.
Dir.mktmpdir("py-install-dispatch-") do |dir|
  fake_bin = File.join(dir, "bin")
  log_file = File.join(dir, "calls.log")
  Dir.mkdir(fake_bin)

  File.symlink(`command -v python3`.strip, File.join(fake_bin, "python"))
  File.write(File.join(fake_bin, "uv"), <<~SH)
    #!/usr/bin/env bash
    echo "uv $*" >> "$DISPATCH_LOG"
    if [[ "${FAIL_UV:-0}" == "1" ]]; then
      exit 42
    fi
  SH
  File.chmod(0o755, File.join(fake_bin, "uv"))

  File.write(File.join(fake_bin, "pip"), <<~SH)
    #!/usr/bin/env bash
    echo "pip $*" >> "$DISPATCH_LOG"
    if [[ "${FAIL_PIP:-0}" == "1" ]]; then
      exit 43
    fi
  SH
  File.chmod(0o755, File.join(fake_bin, "pip"))

  # Stub python to intercept `-m pip install --upgrade pip` while delegating `-c ...` to real python3.
  File.delete(File.join(fake_bin, "python"))
  real_py = `command -v python3`.strip
  File.write(File.join(fake_bin, "python"), <<~SH)
    #!/usr/bin/env bash
    if [[ "${1:-}" == "-m" && "${2:-}" == "pip" ]]; then
      echo "python-pip $*" >> "$DISPATCH_LOG"
      exit 0
    fi
    exec "#{real_py}" "$@"
  SH
  File.chmod(0o755, File.join(fake_bin, "python"))

  dispatch_env = { "PATH" => "#{fake_bin}:#{ENV.fetch("PATH", "")}", "DISPATCH_LOG" => log_file }

  # uv.lock with [project.optional-dependencies].dev -> `uv sync --frozen --extra dev` (and fails closed if uv exits non-zero).
  ws_opt = File.join(dir, "uv-opt")
  Dir.mkdir(ws_opt)
  File.write(File.join(ws_opt, "uv.lock"), "version = 1\n")
  File.write(File.join(ws_opt, "pyproject.toml"), "[project]\nname = \"x\"\n[project.optional-dependencies]\ndev = [\"pytest\"]\n")
  File.write(log_file, "")
  out, st = Open3.capture2e(dispatch_env, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_opt)
  assert_true(st.success? && File.read(log_file).lines.map(&:strip) == ["uv sync --frozen --extra dev"], "expected uv sync --frozen --extra dev, got #{File.read(log_file).inspect} (#{out})")

  File.write(log_file, "")
  _o_fail, st_fail = Open3.capture2e(dispatch_env.merge("FAIL_UV" => "1"), "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_opt)
  assert_true(st_fail.exitstatus == 42 && File.read(log_file).lines.size == 1, "uv sync --extra dev failure must fail closed without retrying without --extra dev")

  # uv.lock with [dependency-groups].dev only -> `uv sync --frozen`.
  ws_grp = File.join(dir, "uv-grp")
  Dir.mkdir(ws_grp)
  File.write(File.join(ws_grp, "uv.lock"), "version = 1\n")
  File.write(File.join(ws_grp, "pyproject.toml"), "[project]\nname = \"x\"\n[dependency-groups]\ndev = [\"pytest\"]\n")
  File.write(log_file, "")
  out, st = Open3.capture2e(dispatch_env, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_grp)
  assert_true(st.success? && File.read(log_file).lines.map(&:strip) == ["uv sync --frozen"], "expected uv sync --frozen for dependency-groups-only project, got #{File.read(log_file).inspect} (#{out})")

  # pip pyproject.toml with [project.optional-dependencies].dev -> `pip install -e .[dev]` (and fails closed if pip fails).
  ws_pip_dev = File.join(dir, "pip-dev")
  Dir.mkdir(ws_pip_dev)
  File.write(File.join(ws_pip_dev, "pyproject.toml"), "[project]\nname = \"x\"\n[project.optional-dependencies]\ndev = [\"pytest\"]\n")
  File.write(log_file, "")
  out, st = Open3.capture2e(dispatch_env, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_pip_dev)
  assert_true(st.success? && File.read(log_file).lines.map(&:strip).last == "pip install -e .[dev]", "expected pip install -e .[dev], got #{File.read(log_file).inspect} (#{out})")

  File.write(log_file, "")
  _o_pfail, st_pfail = Open3.capture2e(dispatch_env.merge("FAIL_PIP" => "1"), "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_pip_dev)
  assert_true(st_pfail.exitstatus == 43 && File.read(log_file).lines.count { |l| l.start_with?("pip ") } == 1, "pip install -e .[dev] failure must fail closed instead of dropping dev deps")

  # pip pyproject.toml without dev extra -> `pip install -e .`.
  ws_pip_base = File.join(dir, "pip-base")
  Dir.mkdir(ws_pip_base)
  File.write(File.join(ws_pip_base, "pyproject.toml"), "[project]\nname = \"x\"\n")
  File.write(log_file, "")
  out, st = Open3.capture2e(dispatch_env, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", install_default, chdir: ws_pip_base)
  assert_true(st.success? && File.read(log_file).lines.map(&:strip).last == "pip install -e .", "expected pip install -e ., got #{File.read(log_file).inspect} (#{out})")
end

cache_key_step = python_steps.find { |s| s["id"] == "python-cache-key" }
assert_true(!cache_key_step.nil?, "reusable-python-ci.yml: missing python-cache-key step")
cache_key_script = cache_key_step.fetch("run").sub(/\Apython\b/, "python3")
Dir.mktmpdir("py-cache-key-check-") do |outer|
  dir = File.join(outer, "repo")
  Dir.mkdir(dir)
  outside_secret = File.join(outer, "outside-requirements.txt")
  File.write(outside_secret, "secret==1.0\n")

  gh_out = File.join(outer, "github.out")
  default_patterns = python_inputs.dig("cache-dependency-path", "default").to_s
  env = {
    "CACHE_DEPENDENCY_PATH" => default_patterns,
    "GITHUB_OUTPUT" => gh_out
  }

  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key on empty repo must succeed: #{out}")
  parsed_empty = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_empty["hash"] == "" && parsed_empty["files"] == "0", "empty repo must emit empty hash/files=0, got #{parsed_empty.inspect}")

  File.symlink(outside_secret, File.join(dir, "requirements-symlink.txt"))
  Dir.mkdir(File.join(outer, "outside-dir"))
  File.write(File.join(outer, "outside-dir/pyproject.toml"), "[project]\nname = 'outside'\n")
  File.symlink(File.join(outer, "outside-dir"), File.join(dir, "symdir"))
  File.write(gh_out, "")
  traversal_env = env.merge("CACHE_DEPENDENCY_PATH" => "../outside-requirements.txt\n/etc/hosts\n#{default_patterns}")
  out, st = Open3.capture2e(traversal_env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key with symlinks/traversal must exit cleanly: #{out}")
  parsed_sym = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_sym["hash"] == "" && parsed_sym["files"] == "0", "symlinks and ../ paths must never be hashed, got #{parsed_sym.inspect}")

  File.write(File.join(dir, "uv.lock"), "version = 1\n")
  File.write(File.join(dir, "requirements-dev.txt"), "pytest==8.3.0\n")
  File.write(File.join(dir, "pyproject.toml"), "[project]\nname = 'demo'\n")
  %w[.venv .lake target].each do |ignored|
    Dir.mkdir(File.join(dir, ignored))
    File.write(File.join(dir, ignored, "requirements.txt"), "ignored==1.0\n")
  end

  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key on populated repo must succeed: #{out}")
  parsed_one = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(
    parsed_one["files"] == "3" && parsed_one["hash"].to_s.match?(/\A[0-9a-f]{64}\z/),
    "expected 3 hashed manifests with 64-hex sha256, got #{parsed_one.inspect}"
  )

  File.write(File.join(dir, "uv.lock"), "version = 1\nrevision = 2\n")
  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key after uv.lock edit must succeed: #{out}")
  parsed_two = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_two["hash"] != parsed_one["hash"], "changing uv.lock must change cache hash")

  File.write(gh_out, "")
  neg_env = env.merge("CACHE_DEPENDENCY_PATH" => "./**/requirements*.txt\n!**/requirements-dev.txt\n./pyproject.toml")
  out, st = Open3.capture2e(neg_env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key with ./ and !negation must succeed: #{out}")
  parsed_neg = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_neg["files"] == "1", "expected !**/requirements-dev.txt negation to leave 1 file (pyproject.toml), got #{parsed_neg.inspect}")
end

# 4. reusable-lean-guard-ci.yml contract: required guard-command + working-directory.
lean_guard_wf = parsed.fetch("reusable-lean-guard-ci.yml")
lean_guard_inputs = workflow_inputs(lean_guard_wf)
assert_true(lean_guard_inputs.dig("guard-command", "required") == true, "reusable-lean-guard-ci.yml: guard-command must be required")
assert_true(
  lean_guard_wf.dig("jobs", "lean-guards", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-lean-guard-ci.yml: must wire defaults.run.working-directory"
)

# 5. reusable-node-pnpm-ci.yml contract + behavioral checks for NODE_OPTIONS flag-injection, pnpm version resolution & shared-HOME race isolation.
node_wf = parsed.fetch("reusable-node-pnpm-ci.yml")
node_inputs = workflow_inputs(node_wf)
node_steps = node_wf.dig("jobs", "node-pnpm-ci", "steps")
assert_true(
  node_wf.dig("jobs", "node-pnpm-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-node-pnpm-ci.yml: must wire defaults.run.working-directory"
)
assert_true(
  node_wf.dig("jobs", "node-pnpm-ci", "env").nil?,
  "reusable-node-pnpm-ci.yml: must not set unvalidated job-level NODE_OPTIONS env before checkout/setup actions"
)
assert_true(node_inputs.dig("cache", "default") == "", "reusable-node-pnpm-ci.yml: cache default must be empty on self-hosted runners")
assert_true(
  node_inputs.dig("cache-dependency-path", "default") == "**/pnpm-lock.yaml",
  "reusable-node-pnpm-ci.yml: cache-dependency-path default must be **/pnpm-lock.yaml"
)

setup_pnpm = node_steps.find { |s| s["uses"].to_s.start_with?("pnpm/action-setup@") }
assert_true(setup_pnpm&.dig("with", "run_install") == false, "reusable-node-pnpm-ci.yml: pnpm/action-setup must set run_install: false")
assert_true(
  setup_pnpm&.dig("with", "dest") == "${{ runner.temp }}/setup-pnpm",
  "reusable-node-pnpm-ci.yml: pnpm/action-setup must isolate dest in ${{ runner.temp }}/setup-pnpm (prevents ~/setup-pnpm multi-runner race)"
)
assert_true(
  setup_pnpm&.dig("with", "package_json_file") == "__resolved_by_workflow__" &&
    setup_pnpm&.dig("with", "version") == "${{ steps.resolve-pnpm.outputs.version }}",
  "reusable-node-pnpm-ci.yml: pnpm/action-setup must consume resolved version without conflicting with package.json#packageManager"
)

setup_node = node_steps.find { |s| s["uses"].to_s.start_with?("actions/setup-node@") }
assert_true(
  setup_node&.dig("with", "cache") == "${{ inputs.cache }}" &&
    setup_node&.dig("with", "cache-dependency-path") == "${{ inputs.cache-dependency-path }}",
  "reusable-node-pnpm-ci.yml: setup-node must wire both cache and cache-dependency-path"
)
node_iso = node_steps.find { |s| s["run"].to_s.include?("pnpm_config_store_dir") }
assert_true(
  node_iso &&
    node_iso.dig("env", "MAX_OLD_SPACE_SIZE") == "${{ inputs.max-old-space-size }}" &&
    %w[TMPDIR NODE_OPTIONS PNPM_HOME npm_config_cache COREPACK_HOME pnpm_config_store_dir XDG_CACHE_HOME].all? { |v| node_iso["run"].include?(v) },
  "reusable-node-pnpm-ci.yml: must validate MAX_OLD_SPACE_SIZE and isolate TMPDIR, NODE_OPTIONS, PNPM_HOME, npm_config_cache, COREPACK_HOME, pnpm_config_store_dir, and XDG_CACHE_HOME in RUNNER_TEMP"
)

# Behavioral check: MAX_OLD_SPACE_SIZE flag injection must fail closed; numeric MB must export clean NODE_OPTIONS.
Dir.mktmpdir("node-heap-val-") do |dir|
  fake_home = File.join(dir, "home")
  rt = File.join(dir, "rt")
  gh_env = File.join(dir, "github.env")
  Dir.mkdir(fake_home)
  Dir.mkdir(rt)

  File.write(gh_env, "")
  out_ok, st_ok = Open3.capture2e(
    { "HOME" => fake_home, "RUNNER_TEMP" => rt, "GITHUB_ENV" => gh_env, "MAX_OLD_SPACE_SIZE" => "8192" },
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: node_iso.fetch("run"),
    chdir: dir
  )
  assert_true(st_ok.success?, "valid MAX_OLD_SPACE_SIZE=8192 must succeed: #{out_ok}")
  assert_true(File.read(gh_env).include?("NODE_OPTIONS=--max-old-space-size=8192\n"), "expected NODE_OPTIONS=--max-old-space-size=8192 in GITHUB_ENV")

  ["", "0", "-512", "4096 --require=/tmp/pwn.js", "4096; touch pwn"].each do |bad_heap|
    File.write(gh_env, "")
    _o_bad, st_bad = Open3.capture2e(
      { "HOME" => fake_home, "RUNNER_TEMP" => rt, "GITHUB_ENV" => gh_env, "MAX_OLD_SPACE_SIZE" => bad_heap },
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: node_iso.fetch("run"),
      chdir: dir
    )
    assert_true(!st_bad.success?, "invalid MAX_OLD_SPACE_SIZE #{bad_heap.inspect} must fail closed")
    assert_true(File.read(gh_env).empty?, "invalid MAX_OLD_SPACE_SIZE must not write GITHUB_ENV")
  end
end

resolve_pnpm_step = node_steps.find { |s| s["id"] == "resolve-pnpm" }
assert_true(!resolve_pnpm_step.nil?, "reusable-node-pnpm-ci.yml: missing resolve-pnpm step")
resolve_pnpm_script = resolve_pnpm_step.fetch("run")
Dir.mktmpdir("resolve-pnpm-check-") do |outer|
  dir = File.join(outer, "ws")
  Dir.mkdir(dir)
  gh_out = File.join(outer, "github.out")

  run_resolve = lambda do |ver_in, workdir|
    File.write(gh_out, "")
    env = {
      "PNPM_VERSION_INPUT" => ver_in,
      "WORKING_DIRECTORY" => workdir,
      "GITHUB_OUTPUT" => gh_out
    }
    out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: resolve_pnpm_script, chdir: dir)
    [st, out, File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h["version"]]
  end

  st, out, ver = run_resolve.call("10", ".")
  assert_true(st.success? && ver == "10", "expected fallback version 10, got #{ver.inspect} (#{out})")

  File.write(File.join(dir, "package.json"), JSON.generate({ "packageManager" => "pnpm@10.33.0+sha512.abcdef1234" }))
  st, out, ver = run_resolve.call("10", ".")
  assert_true(st.success? && ver == "10.33.0", "expected packageManager pnpm@10.33.0+sha512 to resolve 10.33.0, got #{ver.inspect} (#{out})")

  st, out, ver = run_resolve.call("9.15.4", ".")
  assert_true(st.success? && ver == "9.15.4", "explicit pnpm-version must override packageManager, got #{ver.inspect} (#{out})")

  Dir.mkdir(File.join(dir, "subpkg"))
  File.write(File.join(dir, "subpkg/package.json"), JSON.generate({ "packageManager" => "pnpm@9.12.2" }))
  st, out, ver = run_resolve.call("10", "subpkg")
  assert_true(st.success? && ver == "9.12.2", "subdirectory packageManager must win when working-directory is set, got #{ver.inspect} (#{out})")

  # Invalid pnpm-version, path traversal working-directory, absolute path, and symlinked directory must fail closed.
  st, _out, _ver = run_resolve.call("10; echo pwned", ".")
  assert_true(!st.success?, "invalid pnpm-version input must fail closed")

  Dir.mkdir(File.join(outer, "outside-pkg"))
  File.write(File.join(outer, "outside-pkg/package.json"), JSON.generate({ "packageManager" => "pnpm@8.0.0" }))
  File.symlink(File.join(outer, "outside-pkg"), File.join(dir, "sympkg"))

  ["../outside-pkg", "/etc", "sympkg"].each do |bad_wd|
    st_wd, _out_wd, _ver_wd = run_resolve.call("10", bad_wd)
    assert_true(!st_wd.success?, "unsafe working-directory #{bad_wd.inspect} must fail closed")
  end
end

# 6. reusable-swift-ci.yml contract: working-directory + non-empty manifest guard on cache.
swift_wf = parsed.fetch("reusable-swift-ci.yml")
swift_inputs = workflow_inputs(swift_wf)
swift_steps = swift_wf.dig("jobs", "swift-ci", "steps")
assert_true(
  swift_wf.dig("jobs", "swift-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-swift-ci.yml: must wire defaults.run.working-directory"
)
assert_true(swift_inputs.dig("cache", "default") == true, "reusable-swift-ci.yml: cache default must be true")
swift_iso = swift_steps.find { |s| s["run"].to_s.include?("SWIFTPM_MODULECACHE_OVERRIDE") }
assert_true(
  swift_iso && %w[SWIFTPM_MODULECACHE_OVERRIDE CLANG_MODULE_CACHE_PATH TMPDIR TMP TEMP XDG_CACHE_HOME COPYFILE_DISABLE=1].all? { |v| swift_iso["run"].include?(v) },
  "reusable-swift-ci.yml: must isolate SWIFTPM_MODULECACHE_OVERRIDE, CLANG_MODULE_CACHE_PATH, TMPDIR/TMP/TEMP, and XDG_CACHE_HOME in RUNNER_TEMP"
)
swift_cache = swift_steps.find { |s| s["uses"].to_s.start_with?("actions/cache@") }
assert_true(
  swift_cache&.dig("if").to_s.include?("inputs.cache") &&
    swift_cache&.dig("if").to_s.include?("hashFiles('**/Package.resolved', '**/Package.swift') != ''"),
  "reusable-swift-ci.yml: cache step must be gated on inputs.cache and non-empty SwiftPM manifest hash"
)
assert_true(
  swift_cache&.dig("with", "path").to_s.include?("${{ inputs.working-directory }}/.build"),
  "reusable-swift-ci.yml: cache step must cache ${{ inputs.working-directory }}/.build"
)
assert_true(
  swift_cache&.dig("with", "key").to_s.include?("${{ runner.arch }}"),
  "reusable-swift-ci.yml: cache key must include runner.arch"
)

# 7. reusable-release-boundary.yml behavioral contract: execute the embedded scanner directly across edge cases.
rb_wf = parsed.fetch("reusable-release-boundary.yml")
rb_inputs = workflow_inputs(rb_wf)
rb_step = rb_wf.dig("jobs", "release-boundary", "steps").find { |s| s["name"] == "Public-surface voice & internal-name hygiene check" }
assert_true(!rb_step.nil?, "reusable-release-boundary.yml: missing scanner step")
rb_script = rb_step.fetch("run")
assert_true(!rb_script.include?("${{"), "reusable-release-boundary.yml: run script must pass inputs via env, never raw expression interpolation")

base_env = {
  "SCAN_PATHS" => rb_inputs.dig("paths", "default").to_s,
  "BANNED_NAMES" => rb_inputs.dig("banned-names", "default").to_s,
  "SCAN_EXTENSIONS" => rb_inputs.dig("extensions", "default").to_s
}

Dir.mktmpdir("release-boundary-check-") do |outer|
  dir = File.join(outer, "repo")
  Dir.mkdir(dir)
  outside_secret = File.join(outer, "host-secret.md")
  File.write(outside_secret, "GodelLoop\n")

  File.write(File.join(dir, "README.md"), "# Public surface\nClean documentation.\n")
  Dir.mkdir(File.join(dir, "docs"))
  File.write(File.join(dir, "docs/guide.md"), "Verified algorithms.\n")

  %w[.git node_modules .venv __pycache__ .lake target].each do |skip_dir|
    Dir.mkdir(File.join(dir, skip_dir))
    File.write(File.join(dir, skip_dir, "note.md"), "GodelLoop KagamiTop\n")
  end

  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "clean docs must pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "."), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "scanning '.' must skip .git, node_modules, .venv, __pycache__, .lake, and target: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "README.md . docs docs/guide.md"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "overlapping SCAN_PATHS must deduplicate files: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "./README.md ./docs"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "leading ./ scan paths must pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "does-not-exist"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("no scannable files matched"), "missing/empty scan targets must fail instead of vacuous pass: #{out}")

  # Path traversal and absolute paths in SCAN_PATHS must fail closed immediately.
  ["../host-secret.md", "/etc/hosts"].each do |bad_scan_path|
    out_tr, st_tr = Open3.capture2e(base_env.merge("SCAN_PATHS" => bad_scan_path), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
    assert_true(!st_tr.success? && out_tr.include?("invalid scan path"), "outside-workspace SCAN_PATHS #{bad_scan_path.inspect} must fail closed: #{out_tr}")
  end

  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => ""), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("BANNED_NAMES must not be empty"), "empty BANNED_NAMES must fail: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_EXTENSIONS" => "   "), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("SCAN_EXTENSIONS must not be empty"), "empty SCAN_EXTENSIONS must fail: #{out}")

  # Symlinks to files, directories, or intermediate ancestors outside workspace must never be followed.
  File.symlink(outside_secret, File.join(dir, "docs/escape.md"))
  Dir.mkdir(File.join(outer, "outside-docs"))
  File.write(File.join(outer, "outside-docs/leak.md"), "GodelLoop\n")
  File.symlink(File.join(outer, "outside-docs"), File.join(dir, "docs/symdir"))
  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "symlinks must not be traversed or counted: #{out}")
  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "docs/escape.md docs/symdir docs/symdir/leak.md"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("no scannable files matched"), "symlink and symlink-ancestor SCAN_PATHS must fail closed: #{out}")
  File.delete(File.join(dir, "docs/escape.md"))
  File.delete(File.join(dir, "docs/symdir"))

  File.write(File.join(dir, "docs/leak.md"), "Line 1\nDo not leak GodelLoop here.\n")
  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("docs/leak.md:2: internal name 'GodelLoop'"), "leaked default token must fail with file:line: #{out}")
  File.delete(File.join(dir, "docs/leak.md"))

  File.write(File.join(dir, "docs/punct.md"), "Path ~/.internal/config is forbidden.\n")
  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => ".internal @priv-org"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("internal name '.internal'"), "leading-dot token .internal must be caught: #{out}")

  File.write(File.join(dir, "docs/punct.md"), "Identifier my_internal_helper is public.\n")
  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => "internal"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success?, "substring inside identifier my_internal_helper must not false-positive: #{out}")
  File.delete(File.join(dir, "docs/punct.md"))

  File.write(File.join(dir, "docs/NOTES.MD"), "Contains SecretCodename on line 1.\n")
  out, st = Open3.capture2e(
    base_env.merge("BANNED_NAMES" => "SecretCodename", "SCAN_EXTENSIONS" => "md TXT"),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: rb_script,
    chdir: dir
  )
  assert_true(!st.success? && out.include?("docs/NOTES.MD:1: internal name 'SecretCodename'"), "uppercase .MD with dotless SCAN_EXTENSIONS must be scanned: #{out}")
end

# 8. Run the release-boundary scanner against this repository's own public docs and composite actions.
out, st = Open3.capture2e(
  base_env.merge("SCAN_PATHS" => "profile/README.md docs .github/actions", "SCAN_EXTENSIONS" => ".md .txt .html .tsx .ts .yml .yaml"),
  "bash", "--noprofile", "--norc", "-e",
  stdin_data: rb_script,
  chdir: ROOT
)
assert_true(st.success?, "awkronos/.github public docs/actions failed release-boundary check: #{out}")

puts "All #{all_workflow_files.size} reusable workflow contracts, SHA-keyed main concurrency, env-indirection injection guards, SHA pins, RUNNER_TEMP isolations, and behavioral checks passed."
