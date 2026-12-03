require "json"
require "open3"
require "tmpdir"
require "yaml"

ROOT = File.expand_path("..", __dir__)
WORKFLOWS_DIR = File.join(ROOT, ".github/workflows")

EXPECTED_REUSABLES = %w[
  reusable-lean-guard-ci.yml
  reusable-node-pnpm-ci.yml
  reusable-python-ci.yml
  reusable-release-boundary.yml
  reusable-swift-ci.yml
].freeze

DEFAULT_SELF_HOSTED_LABELS = %w[self-hosted macOS ARM64 light ci-pool].freeze
HOSTED_PREFIX_RE = /\A(?:ubuntu|macos|windows)-/i

def assert_true(cond, message)
  abort "CONTRACT FAILURE: #{message}" unless cond
end

def workflow_on(doc)
  doc.fetch("on") { doc.fetch(true) }
end

def workflow_inputs(doc)
  workflow_on(doc).fetch("workflow_call").fetch("inputs")
end

files = Dir.glob(File.join(WORKFLOWS_DIR, "reusable-*.yml")).map { |p| File.basename(p) }.sort
assert_true(files == EXPECTED_REUSABLES, "expected #{EXPECTED_REUSABLES.inspect}, got #{files.inspect}")

parsed = {}

files.each do |name|
  path = File.join(WORKFLOWS_DIR, name)
  raw = File.read(path)
  assert_true(!raw.match?(/^\s*\t/), "#{name}: tab indentation is forbidden in YAML")

  data = YAML.safe_load(raw, aliases: false)
  parsed[name] = data

  on_cfg = workflow_on(data)
  assert_true(on_cfg.is_a?(Hash) && on_cfg.key?("workflow_call"), "#{name}: must trigger on workflow_call")
  assert_true(
    data["permissions"] == { "contents" => "read" },
    "#{name}: must declare least-privilege permissions {contents: read}, got #{data["permissions"].inspect}"
  )

  inputs = workflow_inputs(data)
  assert_true(inputs.key?("timeout-minutes"), "#{name}: must declare timeout-minutes input")
  assert_true(inputs.key?("runs-on"), "#{name}: must declare runs-on input")
  runs_on_default = JSON.parse(inputs.dig("runs-on", "default").to_s)
  assert_true(
    runs_on_default == DEFAULT_SELF_HOSTED_LABELS,
    "#{name}: runs-on default must be #{DEFAULT_SELF_HOSTED_LABELS.inspect}, got #{runs_on_default.inspect}"
  )
  assert_true(
    runs_on_default.none? { |label| label.to_s.match?(HOSTED_PREFIX_RE) },
    "#{name}: runs-on default must never target GitHub-hosted runners: #{runs_on_default.inspect}"
  )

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
end

# 1. reusable-python-ci.yml contract: uv-managed isolated Python + isolated pip/uv caches + behavioral checks.
python_wf = parsed.fetch("reusable-python-ci.yml")
python_inputs = workflow_inputs(python_wf)
python_steps = python_wf.dig("jobs", "python-ci", "steps")
assert_true(python_inputs.dig("cache", "default") == "pip", "reusable-python-ci.yml: cache default must be 'pip'")
dep_globs = python_inputs.dig("cache-dependency-path", "default").to_s.lines.map(&:strip).reject(&:empty?)
assert_true(
  dep_globs.include?("**/requirements*.txt") && dep_globs.include?("**/pyproject.toml"),
  "reusable-python-ci.yml: cache-dependency-path default must cover both **/requirements*.txt and **/pyproject.toml, got #{dep_globs.inspect}"
)

py_setup_uv = python_steps.find { |s| s["uses"].to_s.start_with?("astral-sh/setup-uv@") }
assert_true(
  py_setup_uv && py_setup_uv["uses"].match?(/\Aastral-sh\/setup-uv@[0-9a-f]{40}\z/),
  "reusable-python-ci.yml: must pin astral-sh/setup-uv to a 40-hex commit SHA"
)
assert_true(
  py_setup_uv.dig("with", "enable-cache") == false,
  "reusable-python-ci.yml: astral-sh/setup-uv must disable its own cache (workflow manages gated cache)"
)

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
%w[requirements-dev.txt pyproject.toml requirements.txt].each do |manifest|
  assert_true(
    install_default.include?(manifest),
    "reusable-python-ci.yml: default install-command must handle #{manifest}"
  )
end

# Behavioral check of reusable-python-ci.yml hermetic git + isolated cache env script.
git_iso_step = python_steps.find { |s| s["name"].to_s.include?("hermetic git identity") }
assert_true(!git_iso_step.nil?, "reusable-python-ci.yml: missing hermetic git identity step")
Dir.mktmpdir("git-iso-check-") do |dir|
  fake_home = File.join(dir, "home")
  runner_temp = File.join(dir, "runner-temp")
  github_env = File.join(dir, "github.env")
  Dir.mkdir(fake_home)
  Dir.mkdir(runner_temp)
  File.write(github_env, "")

  env = { "HOME" => fake_home, "RUNNER_TEMP" => runner_temp, "GITHUB_ENV" => github_env }
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: git_iso_step.fetch("run"), chdir: dir)
  assert_true(st.success?, "hermetic git identity step failed: #{out}")
  assert_true(!File.exist?(File.join(fake_home, ".gitconfig")), "hermetic git step must not write to $HOME/.gitconfig")
  exported = File.read(github_env)
  %w[PIP_CACHE_DIR= UV_CACHE_DIR= GIT_CONFIG_GLOBAL= GIT_AUTHOR_NAME=Awkronos\ CI GIT_COMMITTER_EMAIL=ci@awkronos.com].each do |needle|
    assert_true(exported.include?(needle), "hermetic git step must export #{needle.inspect}, got:\n#{exported}")
  end
  git_name, st2 = Open3.capture2e(
    { "HOME" => fake_home, "GIT_CONFIG_GLOBAL" => File.join(runner_temp, "gitconfig") },
    "git", "config", "--global", "--get", "user.name"
  )
  assert_true(st2.success? && git_name.strip == "Awkronos CI", "GIT_CONFIG_GLOBAL must resolve user.name, got #{git_name.inspect}")
end

# Behavioral check of reusable-python-ci.yml cache key computation script.
cache_key_step = python_steps.find { |s| s["id"] == "python-cache-key" }
assert_true(!cache_key_step.nil?, "reusable-python-ci.yml: missing python-cache-key step")
cache_key_script = cache_key_step.fetch("run").sub(/\Apython\b/, "python3")
Dir.mktmpdir("py-cache-key-check-") do |dir|
  gh_out = File.join(dir, "github.out")
  env = {
    "CACHE_DEPENDENCY_PATH" => python_inputs.dig("cache-dependency-path", "default").to_s,
    "GITHUB_OUTPUT" => gh_out
  }

  # Empty repo: exits 0 with empty hash and files=0 (never fails setup).
  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key on empty repo must succeed: #{out}")
  parsed_empty = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_empty["hash"] == "" && parsed_empty["files"] == "0", "empty repo must emit empty hash/files=0, got #{parsed_empty.inspect}")

  # Repo with requirements-dev.txt + pyproject.toml + ignored .venv/requirements.txt.
  File.write(File.join(dir, "requirements-dev.txt"), "pytest==8.3.0\n")
  File.write(File.join(dir, "pyproject.toml"), "[project]\nname = 'demo'\n")
  Dir.mkdir(File.join(dir, ".venv"))
  File.write(File.join(dir, ".venv/requirements.txt"), "ignored==1.0\n")

  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key on populated repo must succeed: #{out}")
  parsed_one = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(
    parsed_one["files"] == "2" && parsed_one["hash"].to_s.match?(/\A[0-9a-f]{64}\z/),
    "expected 2 hashed manifests with 64-hex sha256, got #{parsed_one.inspect}"
  )

  # Editing requirements-dev.txt must change the hash.
  File.write(File.join(dir, "requirements-dev.txt"), "pytest==8.4.0\n")
  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key after edit must succeed: #{out}")
  parsed_two = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_two["hash"] != parsed_one["hash"], "changing requirements-dev.txt must change cache hash")
end

# 2. reusable-lean-guard-ci.yml contract: required guard-command + working-directory + uv-managed Python.
lean_guard_wf = parsed.fetch("reusable-lean-guard-ci.yml")
lean_guard_inputs = workflow_inputs(lean_guard_wf)
lean_guard_steps = lean_guard_wf.dig("jobs", "lean-guards", "steps")
assert_true(lean_guard_inputs.dig("guard-command", "required") == true, "reusable-lean-guard-ci.yml: guard-command must be required")
assert_true(
  lean_guard_wf.dig("jobs", "lean-guards", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-lean-guard-ci.yml: must wire defaults.run.working-directory"
)
lg_setup_uv = lean_guard_steps.find { |s| s["uses"].to_s.start_with?("astral-sh/setup-uv@") }
assert_true(
  lg_setup_uv && lg_setup_uv["uses"].match?(/\Aastral-sh\/setup-uv@[0-9a-f]{40}\z/),
  "reusable-lean-guard-ci.yml: must pin astral-sh/setup-uv to a 40-hex commit SHA"
)

# 3. reusable-node-pnpm-ci.yml & reusable-swift-ci.yml contracts: working-directory + self-hosted cache isolation.
node_wf = parsed.fetch("reusable-node-pnpm-ci.yml")
node_inputs = workflow_inputs(node_wf)
node_steps = node_wf.dig("jobs", "node-pnpm-ci", "steps")
assert_true(
  node_wf.dig("jobs", "node-pnpm-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-node-pnpm-ci.yml: must wire defaults.run.working-directory"
)
assert_true(node_inputs.dig("cache", "default") == "", "reusable-node-pnpm-ci.yml: cache default must be empty on self-hosted runners")
setup_pnpm = node_steps.find { |s| s["uses"].to_s.start_with?("pnpm/action-setup@") }
assert_true(setup_pnpm&.dig("with", "run_install") == false, "reusable-node-pnpm-ci.yml: pnpm/action-setup must set run_install: false")
setup_node = node_steps.find { |s| s["uses"].to_s.start_with?("actions/setup-node@") }
assert_true(setup_node&.dig("with", "cache") == "${{ inputs.cache }}", "reusable-node-pnpm-ci.yml: setup-node must wire inputs.cache")
node_iso = node_steps.find { |s| s["run"].to_s.include?("pnpm_config_store_dir") }
assert_true(
  node_iso && %w[PNPM_HOME npm_config_cache COREPACK_HOME pnpm_config_store_dir].all? { |v| node_iso["run"].include?(v) },
  "reusable-node-pnpm-ci.yml: must isolate PNPM_HOME, npm_config_cache, COREPACK_HOME, and pnpm_config_store_dir in RUNNER_TEMP"
)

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
  swift_iso && %w[SWIFTPM_MODULECACHE_OVERRIDE CLANG_MODULE_CACHE_PATH TMPDIR].all? { |v| swift_iso["run"].include?(v) },
  "reusable-swift-ci.yml: must isolate SWIFTPM_MODULECACHE_OVERRIDE, CLANG_MODULE_CACHE_PATH, and TMPDIR in RUNNER_TEMP"
)
swift_cache = swift_steps.find { |s| s["uses"].to_s.start_with?("actions/cache@") }
assert_true(
  swift_cache&.dig("if") == "${{ inputs.cache }}",
  "reusable-swift-ci.yml: cache step must be gated on inputs.cache"
)
assert_true(
  swift_cache&.dig("with", "path").to_s.include?("${{ inputs.working-directory }}/.build"),
  "reusable-swift-ci.yml: cache step must cache ${{ inputs.working-directory }}/.build"
)
assert_true(
  swift_cache&.dig("with", "key").to_s.include?("${{ runner.arch }}"),
  "reusable-swift-ci.yml: cache key must include runner.arch"
)

# 4. reusable-release-boundary.yml behavioral contract: execute the embedded scanner directly.
rb_wf = parsed.fetch("reusable-release-boundary.yml")
rb_inputs = workflow_inputs(rb_wf)
rb_step = rb_wf.dig("jobs", "release-boundary", "steps").find { |s| s.key?("run") }
assert_true(!rb_step.nil?, "reusable-release-boundary.yml: missing scanner step")
rb_script = rb_step.fetch("run")
assert_true(!rb_script.include?("${{"), "reusable-release-boundary.yml: run script must pass inputs via env, never raw expression interpolation")

base_env = {
  "SCAN_PATHS" => rb_inputs.dig("paths", "default").to_s,
  "BANNED_NAMES" => rb_inputs.dig("banned-names", "default").to_s,
  "SCAN_EXTENSIONS" => rb_inputs.dig("extensions", "default").to_s
}

Dir.mktmpdir("release-boundary-check-") do |dir|
  File.write(File.join(dir, "README.md"), "# Public surface\nClean documentation.\n")
  Dir.mkdir(File.join(dir, "docs"))
  File.write(File.join(dir, "docs/guide.md"), "Verified algorithms.\n")
  # Hidden/vendor dirs with banned tokens must be ignored when scanning "."
  Dir.mkdir(File.join(dir, ".git"))
  File.write(File.join(dir, ".git/note.md"), "GodelLoop\n")
  Dir.mkdir(File.join(dir, "node_modules"))
  File.write(File.join(dir, "node_modules/pkg.md"), "KagamiTop\n")

  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "clean docs must pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "."), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success?, "scanning '.' must skip .git and node_modules: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "does-not-exist"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("no scannable files matched"), "missing/empty scan targets must fail instead of vacuous pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => ""), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("BANNED_NAMES must not be empty"), "empty BANNED_NAMES must fail: #{out}")

  File.write(File.join(dir, "docs/leak.md"), "Line 1\nDo not leak GodelLoop here.\n")
  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("docs/leak.md:2: internal name 'GodelLoop'"), "leaked default token must fail with file:line: #{out}")

  File.delete(File.join(dir, "docs/leak.md"))
  File.write(File.join(dir, "docs/custom.md"), "Internal SecretCodename appears.\n")
  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => "SecretCodename"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("docs/custom.md:1: internal name 'SecretCodename'"), "custom BANNED_NAMES token must fail: #{out}")
end

# 5. Run the release-boundary scanner against this repository's own public docs.
out, st = Open3.capture2e(
  base_env.merge("SCAN_PATHS" => "profile/README.md docs"),
  "bash", "--noprofile", "--norc", "-e",
  stdin_data: rb_script,
  chdir: ROOT
)
assert_true(st.success?, "awkronos/.github public docs failed release-boundary check: #{out}")

puts "All #{files.size} reusable workflow contracts, self-hosted runner policies, and behavioral checks passed."
