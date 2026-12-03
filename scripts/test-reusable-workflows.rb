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

  jobs = data.fetch("jobs")
  assert_true(jobs.size == 1, "#{name}: expected a single job, got #{jobs.keys.inspect}")
  job_id, job = jobs.first
  assert_true(
    job["timeout-minutes"] == "${{ inputs.timeout-minutes }}",
    "#{name}: job #{job_id} must wire timeout-minutes to inputs.timeout-minutes"
  )
end

# 1. reusable-python-ci.yml contract: pip cache must cover requirements-dev.txt & pyproject.toml and allow disabling.
python_wf = parsed.fetch("reusable-python-ci.yml")
python_inputs = workflow_inputs(python_wf)
assert_true(python_inputs.dig("cache", "default") == "pip", "reusable-python-ci.yml: cache default must be 'pip'")
dep_globs = python_inputs.dig("cache-dependency-path", "default").to_s.lines.map(&:strip).reject(&:empty?)
assert_true(
  dep_globs.include?("**/requirements*.txt") && dep_globs.include?("**/pyproject.toml"),
  "reusable-python-ci.yml: cache-dependency-path default must cover both **/requirements*.txt and **/pyproject.toml, got #{dep_globs.inspect}"
)

setup_py = python_wf.dig("jobs", "python-ci", "steps").find { |s| s["uses"].to_s.start_with?("actions/setup-python@") }
assert_true(!setup_py.nil?, "reusable-python-ci.yml: missing actions/setup-python step")
assert_true(setup_py.dig("with", "cache") == "${{ inputs.cache }}", "reusable-python-ci.yml: setup-python must wire inputs.cache")
assert_true(
  setup_py.dig("with", "cache-dependency-path") == "${{ inputs.cache-dependency-path }}",
  "reusable-python-ci.yml: setup-python must wire inputs.cache-dependency-path"
)

install_default = python_inputs.dig("install-command", "default").to_s
%w[requirements-dev.txt pyproject.toml requirements.txt].each do |manifest|
  assert_true(
    install_default.include?(manifest),
    "reusable-python-ci.yml: default install-command must handle #{manifest}"
  )
end

# 2. reusable-lean-guard-ci.yml contract: required guard-command + working-directory parity.
lean_guard_wf = parsed.fetch("reusable-lean-guard-ci.yml")
lean_guard_inputs = workflow_inputs(lean_guard_wf)
assert_true(lean_guard_inputs.dig("guard-command", "required") == true, "reusable-lean-guard-ci.yml: guard-command must be required")
assert_true(
  lean_guard_wf.dig("jobs", "lean-guards", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-lean-guard-ci.yml: must wire defaults.run.working-directory"
)

# 3. reusable-node-pnpm-ci.yml & reusable-swift-ci.yml contracts: working-directory + cache wiring.
node_wf = parsed.fetch("reusable-node-pnpm-ci.yml")
assert_true(
  node_wf.dig("jobs", "node-pnpm-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-node-pnpm-ci.yml: must wire defaults.run.working-directory"
)
setup_node = node_wf.dig("jobs", "node-pnpm-ci", "steps").find { |s| s["uses"].to_s.start_with?("actions/setup-node@") }
assert_true(setup_node&.dig("with", "cache") == "pnpm", "reusable-node-pnpm-ci.yml: setup-node must enable pnpm cache")

swift_wf = parsed.fetch("reusable-swift-ci.yml")
assert_true(
  swift_wf.dig("jobs", "swift-ci", "defaults", "run", "working-directory") == "${{ inputs.working-directory }}",
  "reusable-swift-ci.yml: must wire defaults.run.working-directory"
)
swift_cache = swift_wf.dig("jobs", "swift-ci", "steps").find { |s| s["uses"].to_s.start_with?("actions/cache@") }
assert_true(
  swift_cache&.dig("with", "path").to_s.include?("${{ inputs.working-directory }}/.build"),
  "reusable-swift-ci.yml: cache step must cache ${{ inputs.working-directory }}/.build"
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

# 4. Run the release-boundary scanner against this repository's own public docs.
out, st = Open3.capture2e(
  base_env.merge("SCAN_PATHS" => "profile/README.md docs"),
  "bash", "--noprofile", "--norc", "-e",
  stdin_data: rb_script,
  chdir: ROOT
)
assert_true(st.success?, "awkronos/.github public docs failed release-boundary check: #{out}")

puts "All #{files.size} reusable workflow contracts and release-boundary behaviors passed."
