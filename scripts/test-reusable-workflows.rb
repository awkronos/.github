require "json"
require "open3"
require "tmpdir"
require "yaml"

ROOT = File.expand_path("..", __dir__)
WORKFLOWS_DIR = File.join(ROOT, ".github/workflows")
ACTIONS_DIR = File.join(ROOT, ".github/actions")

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

def assert_true(cond, message)
  abort "CONTRACT FAILURE: #{message}" unless cond
end

def workflow_on(doc)
  doc.fetch("on") { doc.fetch(true) }
end

def workflow_inputs(doc)
  workflow_on(doc).fetch("workflow_call").fetch("inputs")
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

# Ensure no stray push/pull_request workflows exist in .github/workflows/ (public repo + org pool rules).
all_workflow_files = Dir.glob(File.join(WORKFLOWS_DIR, "*.{yml,yaml}")).map { |p| File.basename(p) }.sort
assert_true(
  all_workflow_files == EXPECTED_REUSABLES,
  "expected exact workflow set #{EXPECTED_REUSABLES.inspect}, got #{all_workflow_files.inspect}"
)
assert_true(
  !Dir.exist?(File.join(ROOT, "workflow-templates")) ||
    Dir.glob(File.join(ROOT, "workflow-templates/**/*.{yml,yaml}")).empty?,
  "workflow-templates/ must remain empty or pass full self-hosted + least-privilege audit"
)

# Audit composite actions for 40-hex SHA pinning and zero hosted-runner references.
Dir.glob(File.join(ACTIONS_DIR, "*/action.{yml,yaml}")).sort.each do |action_path|
  rel_action = action_path.sub("#{ROOT}/", "")
  action_doc = YAML.safe_load(File.read(action_path), aliases: false)
  assert_true(
    collect_strings(action_doc).none? { |s| s.match?(HOSTED_RUNNER_RE) },
    "#{rel_action}: must not contain hosted-runner references"
  )
  action_doc.dig("runs", "steps").to_a.each do |step|
    next unless step.key?("uses")

    assert_true(
      step["uses"].to_s.match?(PINNED_ACTION_RE),
      "#{rel_action}: step #{step["name"].inspect} must pin action to 40-hex SHA, got #{step["uses"].inspect}"
    )
  end
end

parsed = {}

all_workflow_files.each do |name|
  path = File.join(WORKFLOWS_DIR, name)
  raw = File.read(path)
  assert_true(!raw.match?(/^\s*\t/), "#{name}: tab indentation is forbidden in YAML")

  data = YAML.safe_load(raw, aliases: false)
  parsed[name] = data

  on_cfg = workflow_on(data)
  assert_true(
    on_cfg.is_a?(Hash) && on_cfg.keys == ["workflow_call"],
    "#{name}: must trigger exclusively on workflow_call, got #{on_cfg.inspect}"
  )
  assert_true(
    data["permissions"] == { "contents" => "read" },
    "#{name}: must declare top-level least-privilege permissions {contents: read}, got #{data["permissions"].inspect}"
  )
  assert_true(
    collect_strings(data).none? { |s| s.match?(HOSTED_RUNNER_RE) },
    "#{name}: must not reference GitHub-hosted runner labels anywhere in workflow definition"
  )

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

  jobs = data.fetch("jobs")
  assert_true(jobs.size == 1, "#{name}: expected a single job, got #{jobs.keys.inspect}")
  job_id, job = jobs.first
  assert_true(
    job["permissions"] == { "contents" => "read" },
    "#{name}: job #{job_id} must declare job-level least-privilege permissions {contents: read}, got #{job["permissions"].inspect}"
  )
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

  steps.each do |s|
    if s.key?("uses")
      assert_true(
        s["uses"].to_s.match?(PINNED_ACTION_RE),
        "#{name}: step #{s["name"].inspect} must pin action to a 40-hex commit SHA, got #{s["uses"].inspect}"
      )
    end
    if s.key?("run") && s["run"].to_s.include?("\n")
      assert_true(
        !s["run"].to_s.include?("${{"),
        "#{name}: multi-line run step #{s["name"].inspect} must pass inputs via env rather than raw ${{ }} interpolation"
      )
    end
  end

  # Behavioral check that every workflow isolates per-job git state inside $RUNNER_TEMP without touching $HOME.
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
    %w[GIT_CONFIG_GLOBAL= GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0].each do |needle|
      assert_true(exported.include?(needle), "#{name}: isolation step must export #{needle.inspect}, got:\n#{exported}")
    end
    git_name, st2 = Open3.capture2e(
      { "HOME" => fake_home, "GIT_CONFIG_GLOBAL" => File.join(runner_temp, "gitconfig"), "GIT_CONFIG_NOSYSTEM" => "1" },
      "git", "config", "--global", "--get", "user.name"
    )
    assert_true(st2.success? && git_name.strip == "Awkronos CI", "#{name}: GIT_CONFIG_GLOBAL must resolve user.name, got #{git_name.inspect}")
  end
end

# 1. Shared Python & Lean-Guard hermetic Python/uv/pytest isolation contract.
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
    job.dig("env", "PYTHONDONTWRITEBYTECODE") == "1",
    "#{wf_name}: job #{job_id} must set PYTHONDONTWRITEBYTECODE=1"
  )

  iso_step = steps.find { |s| s["name"].to_s.include?("hermetic git identity") }
  %w[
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
    prov_step["run"].to_s.include?("VIRTUAL_ENV=$venv") && prov_step["run"].to_s.include?("UV_PROJECT_ENVIRONMENT=$venv"),
    "#{wf_name}: Python provisioning must export both VIRTUAL_ENV and UV_PROJECT_ENVIRONMENT to RUNNER_TEMP venv"
  )
end

# 2. reusable-python-ci.yml contract + behavioral checks (uv.lock sync + cache key edge cases).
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

# Behavioral check of default install-command on an offline uv.lock workspace (must sync into UV_PROJECT_ENVIRONMENT without creating ./.venv).
if system("command -v uv >/dev/null 2>&1")
  Dir.mktmpdir("py-uv-install-check-") do |dir|
    ws = File.join(dir, "ws")
    rt = File.join(dir, "rt")
    venv = File.join(rt, "python-ci-venv")
    Dir.mkdir(ws)
    Dir.mkdir(rt)
    _o, s_venv = Open3.capture2e("uv", "venv", venv, "--python", "3.13")
    if s_venv.success?
      File.write(
        File.join(ws, "pyproject.toml"),
        "[project]\nname = \"fixture\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = []\n\n[tool.uv]\npackage = false\n"
      )
      lock_out, s_lock = Open3.capture2e("uv", "lock", "--offline", chdir: ws)
      assert_true(s_lock.success?, "uv lock --offline failed on empty fixture: #{lock_out}")

      env = ENV.to_h.merge(
        "VIRTUAL_ENV" => venv,
        "UV_PROJECT_ENVIRONMENT" => venv,
        "UV_CACHE_DIR" => File.join(rt, "uv-cache"),
        "PATH" => "#{venv}/bin:#{ENV.fetch("PATH", "")}"
      )
      out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-ec", install_default, chdir: ws)
      assert_true(st.success?, "default install-command failed on uv.lock project: #{out}")
      assert_true(!File.exist?(File.join(ws, ".venv")), "uv.lock install branch must target UV_PROJECT_ENVIRONMENT, not workspace .venv")
    end
  end
end

# Behavioral check of reusable-python-ci.yml cache key computation script (including !negation, ./ prefix, and symlink/traversal rejection).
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

  # Empty repo: exits 0 with empty hash and files=0.
  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key on empty repo must succeed: #{out}")
  parsed_empty = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_empty["hash"] == "" && parsed_empty["files"] == "0", "empty repo must emit empty hash/files=0, got #{parsed_empty.inspect}")

  # Symlinked manifest and path traversal patterns must be rejected.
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

  # Repo with uv.lock + requirements-dev.txt + pyproject.toml + ignored .venv/.lake/target files.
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

  # Editing uv.lock must change the hash.
  File.write(File.join(dir, "uv.lock"), "version = 1\nrevision = 2\n")
  File.write(gh_out, "")
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key after uv.lock edit must succeed: #{out}")
  parsed_two = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_two["hash"] != parsed_one["hash"], "changing uv.lock must change cache hash")

  # Leading ./ and !negated exclude globs must be honored.
  File.write(gh_out, "")
  neg_env = env.merge("CACHE_DEPENDENCY_PATH" => "./**/requirements*.txt\n!**/requirements-dev.txt\n./pyproject.toml")
  out, st = Open3.capture2e(neg_env, "bash", "--noprofile", "--norc", "-e", stdin_data: cache_key_script, chdir: dir)
  assert_true(st.success?, "python-cache-key with ./ and !negation must succeed: #{out}")
  parsed_neg = File.read(gh_out).lines.map { |l| l.strip.split("=", 2) }.to_h
  assert_true(parsed_neg["files"] == "1", "expected !**/requirements-dev.txt negation to leave 1 file (pyproject.toml), got #{parsed_neg.inspect}")
end

# 3. reusable-lean-guard-ci.yml contract: required guard-command + working-directory.
lean_guard_wf = parsed.fetch("reusable-lean-guard-ci.yml")
lean_guard_inputs = workflow_inputs(lean_guard_wf)
assert_true(lean_guard_inputs.dig("guard-command", "required") == true, "reusable-lean-guard-ci.yml: guard-command must be required")
assert_true(
  lean_guard_wf.dig("jobs", "lean-guards", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-lean-guard-ci.yml: must wire defaults.run.working-directory"
)

# 4. reusable-node-pnpm-ci.yml contract + behavioral checks for pnpm version resolution & shared-HOME race isolation.
node_wf = parsed.fetch("reusable-node-pnpm-ci.yml")
node_inputs = workflow_inputs(node_wf)
node_steps = node_wf.dig("jobs", "node-pnpm-ci", "steps")
assert_true(
  node_wf.dig("jobs", "node-pnpm-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-node-pnpm-ci.yml: must wire defaults.run.working-directory"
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
  node_iso && %w[PNPM_HOME npm_config_cache COREPACK_HOME pnpm_config_store_dir XDG_CACHE_HOME].all? { |v| node_iso["run"].include?(v) },
  "reusable-node-pnpm-ci.yml: must isolate PNPM_HOME, npm_config_cache, COREPACK_HOME, pnpm_config_store_dir, and XDG_CACHE_HOME in RUNNER_TEMP"
)

resolve_pnpm_step = node_steps.find { |s| s["id"] == "resolve-pnpm" }
assert_true(!resolve_pnpm_step.nil?, "reusable-node-pnpm-ci.yml: missing resolve-pnpm step")
resolve_pnpm_script = resolve_pnpm_step.fetch("run")
Dir.mktmpdir("resolve-pnpm-check-") do |dir|
  gh_out = File.join(dir, "github.out")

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

  # No package.json -> falls back to default "10".
  st, out, ver = run_resolve.call("10", ".")
  assert_true(st.success? && ver == "10", "expected fallback version 10, got #{ver.inspect} (#{out})")

  # package.json with Corepack packageManager+sha512 metadata -> resolves exact semver and strips +sha512.
  File.write(File.join(dir, "package.json"), JSON.generate({ "packageManager" => "pnpm@10.33.0+sha512.abcdef1234" }))
  st, out, ver = run_resolve.call("10", ".")
  assert_true(st.success? && ver == "10.33.0", "expected packageManager pnpm@10.33.0+sha512 to resolve 10.33.0, got #{ver.inspect} (#{out})")

  # Explicit non-default pnpm-version input overrides packageManager.
  st, out, ver = run_resolve.call("9.15.4", ".")
  assert_true(st.success? && ver == "9.15.4", "explicit pnpm-version must override packageManager, got #{ver.inspect} (#{out})")

  # Subdirectory working-directory package.json takes precedence over root package.json.
  Dir.mkdir(File.join(dir, "subpkg"))
  File.write(File.join(dir, "subpkg/package.json"), JSON.generate({ "packageManager" => "pnpm@9.12.2" }))
  st, out, ver = run_resolve.call("10", "subpkg")
  assert_true(st.success? && ver == "9.12.2", "subdirectory packageManager must win when working-directory is set, got #{ver.inspect} (#{out})")

  # Invalid/injected pnpm-version input must fail closed.
  st, _out, _ver = run_resolve.call("10; echo pwned", ".")
  assert_true(!st.success?, "invalid pnpm-version input must fail closed")
end

# 5. reusable-swift-ci.yml contract: working-directory + non-empty manifest guard on cache.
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
  swift_iso && %w[SWIFTPM_MODULECACHE_OVERRIDE CLANG_MODULE_CACHE_PATH TMPDIR XDG_CACHE_HOME].all? { |v| swift_iso["run"].include?(v) },
  "reusable-swift-ci.yml: must isolate SWIFTPM_MODULECACHE_OVERRIDE, CLANG_MODULE_CACHE_PATH, TMPDIR, and XDG_CACHE_HOME in RUNNER_TEMP"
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

# 6. reusable-release-boundary.yml behavioral contract: execute the embedded scanner directly across edge cases.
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

  # Hidden/vendor/build dirs with banned tokens must be ignored when scanning "."
  %w[.git node_modules .venv __pycache__ .lake target].each do |skip_dir|
    Dir.mkdir(File.join(dir, skip_dir))
    File.write(File.join(dir, skip_dir, "note.md"), "GodelLoop KagamiTop\n")
  end

  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "clean docs must pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "."), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success?, "scanning '.' must skip .git, node_modules, .venv, __pycache__, .lake, and target: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "does-not-exist"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("no scannable files matched"), "missing/empty scan targets must fail instead of vacuous pass: #{out}")

  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => ""), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("BANNED_NAMES must not be empty"), "empty BANNED_NAMES must fail: #{out}")

  out, st = Open3.capture2e(base_env.merge("SCAN_EXTENSIONS" => "   "), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("SCAN_EXTENSIONS must not be empty"), "empty SCAN_EXTENSIONS must fail: #{out}")

  # Symlinks to files or directories outside workspace must never be followed.
  File.symlink(outside_secret, File.join(dir, "docs/escape.md"))
  Dir.mkdir(File.join(outer, "outside-docs"))
  File.write(File.join(outer, "outside-docs/leak.md"), "GodelLoop\n")
  File.symlink(File.join(outer, "outside-docs"), File.join(dir, "docs/symdir"))
  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success? && out.include?("passed across 2 file(s)"), "symlinks must not be traversed or counted: #{out}")
  out, st = Open3.capture2e(base_env.merge("SCAN_PATHS" => "docs/escape.md docs/symdir"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("no scannable files matched"), "symlink-only SCAN_PATHS must fail closed: #{out}")
  File.delete(File.join(dir, "docs/escape.md"))
  File.delete(File.join(dir, "docs/symdir"))

  # Default token detection with exact file:line reporting.
  File.write(File.join(dir, "docs/leak.md"), "Line 1\nDo not leak GodelLoop here.\n")
  out, st = Open3.capture2e(base_env, "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("docs/leak.md:2: internal name 'GodelLoop'"), "leaked default token must fail with file:line: #{out}")
  File.delete(File.join(dir, "docs/leak.md"))

  # Punctuation-bounded tokens (.internal, @handle, --flag) must match without false-positiving inside longer words.
  File.write(File.join(dir, "docs/punct.md"), "Path ~/.internal/config is forbidden.\n")
  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => ".internal @priv-org"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(!st.success? && out.include?("internal name '.internal'"), "leading-dot token .internal must be caught: #{out}")

  File.write(File.join(dir, "docs/punct.md"), "Identifier my_internal_helper is public.\n")
  out, st = Open3.capture2e(base_env.merge("BANNED_NAMES" => "internal"), "bash", "--noprofile", "--norc", "-e", stdin_data: rb_script, chdir: dir)
  assert_true(st.success?, "substring inside identifier my_internal_helper must not false-positive: #{out}")
  File.delete(File.join(dir, "docs/punct.md"))

  # Case-insensitive and dotless extension specifications (e.g. "md TXT" matching NOTES.MD).
  File.write(File.join(dir, "docs/NOTES.MD"), "Contains SecretCodename on line 1.\n")
  out, st = Open3.capture2e(
    base_env.merge("BANNED_NAMES" => "SecretCodename", "SCAN_EXTENSIONS" => "md TXT"),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: rb_script,
    chdir: dir
  )
  assert_true(!st.success? && out.include?("docs/NOTES.MD:1: internal name 'SecretCodename'"), "uppercase .MD with dotless SCAN_EXTENSIONS must be scanned: #{out}")
end

# 7. Run the release-boundary scanner against this repository's own public docs and workflows.
out, st = Open3.capture2e(
  base_env.merge("SCAN_PATHS" => "profile/README.md docs"),
  "bash", "--noprofile", "--norc", "-e",
  stdin_data: rb_script,
  chdir: ROOT
)
assert_true(st.success?, "awkronos/.github public docs failed release-boundary check: #{out}")

puts "All #{all_workflow_files.size} reusable workflow contracts, SHA pins, least-privilege permissions, RUNNER_TEMP isolations, and behavioral checks passed."
