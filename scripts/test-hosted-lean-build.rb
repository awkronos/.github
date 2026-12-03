require "json"
require "open3"
require "tmpdir"
require "yaml"

TOOLCHAIN = "leanprover/lean4:v4.35.0-rc4"
ACTION = File.expand_path("../.github/actions/hosted-lean-build/action.yml", __dir__)
EXPECTED_LEAN_ACTION_INPUTS = {
  "auto-config" => "true",
  "build" => "false",
  "test" => "false",
  "lint" => "false"
}.freeze

runs = YAML.safe_load(File.read(ACTION)).fetch("runs")
abort "expected a composite action" unless runs.fetch("using") == "composite"

steps = runs.fetch("steps")
abort "expected exactly two steps (lean-action setup + lake build)" unless steps.size == 2

setup, build = steps
setup_uses = setup.fetch("uses", "")
abort "setup step must pin leanprover/lean-action to a 40-hex commit SHA, got: #{setup_uses.inspect}" unless
  setup_uses.match?(/\Aleanprover\/lean-action@[0-9a-f]{40}\z/)
abort "setup step must configure lean-action with #{EXPECTED_LEAN_ACTION_INPUTS.inspect}, got: #{setup["with"].inspect}" unless
  setup.fetch("with", {}) == EXPECTED_LEAN_ACTION_INPUTS

abort "build step must use Bash in the caller workspace" unless
  build.fetch("shell") == "bash" && build.fetch("working-directory") == '${{ github.workspace }}'

toolchains, status = Open3.capture2e("elan", "toolchain", "list")
abort "the local runner must already have #{TOOLCHAIN} installed" unless
  status.success? && toolchains.lines.any? { |line| line.split.first == TOOLCHAIN }

build_script = build.fetch("run")
manifest = {
  "version" => "1.3.0",
  "packagesDir" => ".lake/packages",
  "packages" => [],
  "name" => "fixture",
  "lakeDir" => ".lake",
  "fixedToolchain" => false
}

Dir.mktmpdir("lean-build-check-") do |workspace|
  File.write(File.join(workspace, "lean-toolchain"), "#{TOOLCHAIN}\n")
  File.write(File.join(workspace, "lakefile.toml"), <<~TOML)
    name = "fixture"
    defaultTargets = ["Fixture"]

    [[lean_lib]]
    name = "Fixture"
  TOML
  # Match lean-action's config.sh precondition (see run 46932793493 vs 46932960381).
  File.write(File.join(workspace, "lake-manifest.json"), "#{JSON.generate(manifest)}\n")

  source = File.join(workspace, "Fixture.lean")
  module_path = File.join(workspace, ".lake/build/lib/lean/Fixture.olean")
  log_path = File.join(workspace, "lake-build.log")
  # Omit -o pipefail on the outer bash invocation so action.yml's own `set -o pipefail` is tested.
  command = ["bash", "--noprofile", "--norc", "-e"]

  File.write(source, <<~LEAN)
    theorem witness : (2 : Nat) = 2 := rfl
    #print axioms witness
  LEAN
  output, result = Open3.capture2e(*command, stdin_data: build_script, chdir: workspace)
  log = File.exist?(log_path) ? File.read(log_path) : ""
  abort output unless
    result.success? &&
    File.size?(module_path) &&
    log.include?("'witness' does not depend on any axioms")

  File.write(source, "theorem invalid : (2 : Nat) = 3 := rfl\n")
  output, result = Open3.capture2e(*command, stdin_data: build_script, chdir: workspace)
  log = File.read(log_path)
  abort output unless !result.success? && log.include?("error: Fixture.lean:") && log.include?("Type mismatch")

  # Red-first check: stripping `set -o pipefail` must let `tee` mask the compiler failure.
  unprotected = build_script.lines.reject { |line| line.strip == "set -o pipefail" }.join
  abort "expected action build script to contain `set -o pipefail`" if unprotected == build_script
  _mut_out, mut_result = Open3.capture2e(*command, stdin_data: unprotected, chdir: workspace)
  abort "expected stripping `set -o pipefail` to mask failure (non-vacuous pipeline check)" unless mut_result.success?
end

puts "Lean build contract passed: lean-action pin, valid build + axiom log capture, and pipefail failure propagation."
