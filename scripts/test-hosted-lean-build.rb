require "open3"
require "tmpdir"
require "yaml"

TOOLCHAIN = "leanprover/lean4:v4.35.0-rc4"
ACTION = File.expand_path("../.github/actions/hosted-lean-build/action.yml", __dir__)

runs = YAML.safe_load(File.read(ACTION)).fetch("runs")
abort "expected a composite action" unless runs.fetch("using") == "composite"

build_steps = runs.fetch("steps").select { |step| step.key?("run") }
abort "expected a single build step" unless build_steps.size == 1

build = build_steps.first
abort "build must use Bash in the caller workspace" unless
  build.fetch("shell") == "bash" && build.fetch("working-directory") == '${{ github.workspace }}'

toolchains, status = Open3.capture2e("elan", "toolchain", "list")
abort "the local runner must already have #{TOOLCHAIN} installed" unless
  status.success? && toolchains.lines.any? { |line| line.split.first == TOOLCHAIN }

Dir.mktmpdir("lean-build-check-") do |workspace|
  File.write(File.join(workspace, "lean-toolchain"), "#{TOOLCHAIN}\n")
  File.write(File.join(workspace, "lakefile.toml"), <<~TOML)
    name = "fixture"
    defaultTargets = ["Fixture"]

    [[lean_lib]]
    name = "Fixture"
  TOML

  source = File.join(workspace, "Fixture.lean")
  module_path = File.join(workspace, ".lake/build/lib/lean/Fixture.olean")
  log_path = File.join(workspace, "lake-build.log")
  command = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]

  File.write(source, "theorem witness : (2 : Nat) = 2 := rfl\n")
  output, result = Open3.capture2e(*command, stdin_data: build.fetch("run"), chdir: workspace)
  abort output unless result.success? && File.size?(module_path) && File.size?(log_path)

  File.write(source, "theorem invalid : (2 : Nat) = 3 := rfl\n")
  output, result = Open3.capture2e(*command, stdin_data: build.fetch("run"), chdir: workspace)
  log = File.read(log_path)
  abort output unless !result.success? && log.include?("error: Fixture.lean:") && log.include?("Type mismatch")
end

puts "Lean build compiled a valid theorem and refused an invalid theorem with its diagnostic intact."
