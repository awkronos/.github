require "json"
require "open3"
require "tmpdir"
require "yaml"

PREFERRED_TOOLCHAIN = ENV["LEAN_TEST_TOOLCHAIN"]
ACTION = File.expand_path("../.github/actions/hosted-lean-build/action.yml", __dir__)
EXPECTED_LEAN_ACTION_INPUTS = {
  "auto-config" => "true",
  "build" => "false",
  "test" => "false",
  "lint" => "false"
}.freeze

def assert_true(cond, message)
  abort "CONTRACT FAILURE: #{message}" unless cond
end

doc = YAML.safe_load(File.read(ACTION), aliases: false)
inputs = doc.fetch("inputs")
assert_true(
  inputs.dig("lock-timeout-seconds", "required") == false &&
    inputs.dig("lock-timeout-seconds", "default") == "1800",
  "lock-timeout-seconds input must be optional with default '1800'"
)
assert_true(
  inputs.dig("targets", "required") == false &&
    inputs.dig("targets", "default") == "",
  "targets input must be optional with default ''"
)

runs = doc.fetch("runs")
assert_true(runs.fetch("using") == "composite", "expected a composite action")

steps = runs.fetch("steps")
assert_true(
  steps.size == 3,
  "expected 3 steps (RUNNER_TEMP isolation + lean-action setup + locked lake build), got #{steps.size}"
)

iso, setup, build = steps

[iso, build].each do |step|
  assert_true(
    step.fetch("shell") == "bash" && step.fetch("working-directory") == "${{ github.workspace }}",
    "step #{step["name"].inspect} must use shell: bash in ${{ github.workspace }}"
  )
  assert_true(
    !step.fetch("run").include?("${{"),
    "step #{step["name"].inspect} must not interpolate ${{ }} inside run: script"
  )
end

setup_uses = setup.fetch("uses", "")
assert_true(
  setup_uses.match?(/\Aleanprover\/lean-action@[0-9a-f]{40}\z/),
  "setup step must pin leanprover/lean-action to a 40-hex commit SHA, got: #{setup_uses.inspect}"
)
assert_true(
  setup.fetch("with", {}) == EXPECTED_LEAN_ACTION_INPUTS,
  "setup step must configure lean-action with #{EXPECTED_LEAN_ACTION_INPUTS.inspect}, got: #{setup["with"].inspect}"
)
assert_true(
  build.fetch("env") == {
    "LOCK_TIMEOUT_SECONDS" => "${{ inputs.lock-timeout-seconds }}",
    "LAKE_TARGETS" => "${{ inputs.targets }}"
  },
  "build step must pass lock-timeout-seconds and targets via env:, got: #{build["env"].inspect}"
)

# 1. Behavioral test of Step 1: RUNNER_TEMP cache/tmpdir/git isolation without touching $HOME.
iso_script = iso.fetch("run")
Dir.mktmpdir("lean-action-iso-") do |dir|
  fake_home = File.join(dir, "home")
  runner_temp = File.join(dir, "runner-temp")
  github_env = File.join(dir, "github.env")
  Dir.mkdir(fake_home)
  Dir.mkdir(runner_temp)
  File.write(github_env, "")

  env = { "HOME" => fake_home, "RUNNER_TEMP" => runner_temp, "GITHUB_ENV" => github_env }
  out, st = Open3.capture2e(env, "bash", "--noprofile", "--norc", "-e", stdin_data: iso_script, chdir: dir)
  assert_true(st.success?, "isolation step failed: #{out}")
  assert_true(Dir.children(fake_home).empty?, "isolation step must not write to $HOME, got #{Dir.children(fake_home).inspect}")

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
    assert_true(exported.include?(needle), "isolation step must export #{needle}, got:\n#{exported}")
  end
  assert_true(
    Dir.exist?(File.join(runner_temp, "hosted-lean-build/tmp")) &&
      Dir.exist?(File.join(runner_temp, "hosted-lean-build/xdg-cache")),
    "isolation step must create tmp and xdg-cache under RUNNER_TEMP/hosted-lean-build"
  )

  # Missing RUNNER_TEMP must fail closed in Step 1.
  _out_missing, st_missing = Open3.capture2e(
    { "HOME" => fake_home, "RUNNER_TEMP" => "", "GITHUB_ENV" => github_env },
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: iso_script,
    chdir: dir
  )
  assert_true(!st_missing.success?, "Step 1 must fail closed when RUNNER_TEMP is empty")
end

# 2. Behavioral test of Step 3: real Lake build, axiom log capture, ambient git/cache env scrubbing, and pipefail mutation check.
toolchains_out, status = Open3.capture2e("elan", "toolchain", "list")
assert_true(status.success?, "elan toolchain list failed: #{toolchains_out}")
installed_lean4 = toolchains_out.lines.map { |line| line.split.first }.compact.select { |tc| tc.start_with?("leanprover/lean4:") }
default_lean4 = toolchains_out.lines.find { |line| line.include?("(default)") }&.split&.first
toolchain =
  if PREFERRED_TOOLCHAIN && !PREFERRED_TOOLCHAIN.empty?
    assert_true(
      installed_lean4.include?(PREFERRED_TOOLCHAIN),
      "requested LEAN_TEST_TOOLCHAIN=#{PREFERRED_TOOLCHAIN} is not installed (installed: #{installed_lean4.inspect})"
    )
    PREFERRED_TOOLCHAIN
  elsif default_lean4&.start_with?("leanprover/lean4:")
    default_lean4
  else
    installed_lean4.max
  end
assert_true(
  !toolchain.nil? && !toolchain.empty?,
  "the local runner must already have a leanprover/lean4:* toolchain installed (got: #{toolchains_out.inspect})"
)

elan_home = ENV["ELAN_HOME"] || File.expand_path("~/.elan")
build_script = build.fetch("run")
manifest = {
  "version" => "1.3.0",
  "packagesDir" => ".lake/packages",
  "packages" => [],
  "name" => "fixture",
  "lakeDir" => ".lake",
  "fixedToolchain" => false
}

Dir.mktmpdir("lean-build-check-") do |outer|
  workspace = File.join(outer, "ws")
  fake_home = File.join(outer, "home")
  runner_temp = File.join(outer, "runner-temp")
  Dir.mkdir(workspace)
  Dir.mkdir(fake_home)
  Dir.mkdir(runner_temp)

  File.write(File.join(workspace, "lean-toolchain"), "#{toolchain}\n")
  File.write(File.join(workspace, "lakefile.toml"), <<~TOML)
    name = "fixture"
    defaultTargets = ["Fixture"]

    [[lean_lib]]
    name = "Fixture"
  TOML
  # Match lean-action's config.sh precondition (see run 46932793493 vs 46932960381).
  File.write(File.join(workspace, "lake-manifest.json"), "#{JSON.generate(manifest)}\n")

  # Plant an untrusted workspace .claude/hooks/lean-build-lock.sh to verify it is NEVER executed.
  Dir.mkdir(File.join(workspace, ".claude"))
  Dir.mkdir(File.join(workspace, ".claude/hooks"))
  untrusted_marker = File.join(outer, "untrusted-workspace-hook-ran")
  untrusted_hook = File.join(workspace, ".claude/hooks/lean-build-lock.sh")
  File.write(untrusted_hook, "#!/usr/bin/env bash\ntouch #{untrusted_marker}\nexit 99\n")
  File.chmod(0o755, untrusted_hook)

  source = File.join(workspace, "Fixture.lean")
  module_path = File.join(workspace, ".lake/build/lib/lean/Fixture.olean")
  log_path = File.join(workspace, "lake-build.log")
  # Omit -o pipefail on the outer bash invocation so action.yml's own `set -o pipefail` is tested.
  command = ["bash", "--noprofile", "--norc", "-e"]
  base_env = {
    "HOME" => fake_home,
    "ELAN_HOME" => elan_home,
    "RUNNER_TEMP" => runner_temp,
    "GIT_DIR" => "/nonexistent/poisoned-git-dir",
    "GIT_INDEX_FILE" => "/nonexistent/poisoned-index",
    "LAKE_ARTIFACT_CACHE" => "/nonexistent/poisoned-lake-cache"
  }

  File.write(source, <<~LEAN)
    theorem witness : (2 : Nat) = 2 := rfl
    #print axioms witness
  LEAN
  output, result = Open3.capture2e(base_env, *command, stdin_data: build_script, chdir: workspace)
  log = File.exist?(log_path) ? File.read(log_path) : ""
  assert_true(
    result.success? &&
      File.size?(module_path) &&
      log.include?("'witness' does not depend on any axioms"),
    "expected valid Lean build + axiom log capture, got:\n#{output}"
  )
  assert_true(!File.exist?(untrusted_marker), "workspace .claude/hooks/lean-build-lock.sh must never be executed")
  assert_true(Dir.children(fake_home).empty?, "Lean build must not pollute isolated $HOME, got #{Dir.children(fake_home).inspect}")

  # Explicit valid target, whitespace-only targets (macOS bash 3.2 empty-array safety), and multiline targets via LAKE_TARGETS env indirection.
  output_tgt, result_tgt = Open3.capture2e(
    base_env.merge("LAKE_TARGETS" => "Fixture"),
    *command,
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(result_tgt.success?, "explicit LAKE_TARGETS=Fixture must succeed: #{output_tgt}")

  output_ws_tgt, result_ws_tgt = Open3.capture2e(
    base_env.merge("LAKE_TARGETS" => "   \n  "),
    *command,
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(result_ws_tgt.success?, "whitespace-only LAKE_TARGETS must fall back to defaultTargets without unbound-array crash: #{output_ws_tgt}")

  # Invalid/injected inputs (including line 2 of multiline LAKE_TARGETS) must fail closed with exit code 2 before invoking lake.
  [
    { "LOCK_TIMEOUT_SECONDS" => "10; echo pwned" },
    { "LOCK_TIMEOUT_SECONDS" => "-1" },
    { "LAKE_TARGETS" => "--help" },
    { "LAKE_TARGETS" => "Fixture; touch #{untrusted_marker}" },
    { "LAKE_TARGETS" => "Fixture\n--help" },
    { "LAKE_TARGETS" => "../escape" },
    { "LEAN_BUILD_LOCK_SH" => File.join(outer, "missing-lock.sh") }
  ].each do |bad_overrides|
    _bad_out, bad_res = Open3.capture2e(base_env.merge(bad_overrides), *command, stdin_data: build_script, chdir: workspace)
    assert_true(
      !bad_res.success? && bad_res.exitstatus == 2,
      "invalid override #{bad_overrides.inspect} must exit 2, got #{bad_res.exitstatus.inspect}"
    )
    assert_true(!File.exist?(untrusted_marker), "injected target must never execute shell payload")
  end

  File.write(source, "theorem invalid : (2 : Nat) = 3 := rfl\n")
  output, result = Open3.capture2e(base_env, *command, stdin_data: build_script, chdir: workspace)
  log = File.read(log_path)
  assert_true(
    !result.success? && log.include?("error: Fixture.lean:") && log.include?("Type mismatch"),
    "expected compiler failure in lake-build.log, got:\n#{output}"
  )

  # Red-first check: stripping `set -o pipefail` must let `tee` mask the compiler failure.
  unprotected = build_script.lines.reject { |line| line.strip == "set -o pipefail" }.join
  assert_true(unprotected != build_script, "expected action build script to contain standalone `set -o pipefail`")
  _mut_out, mut_result = Open3.capture2e(base_env, *command, stdin_data: unprotected, chdir: workspace)
  assert_true(mut_result.success?, "expected stripping `set -o pipefail` to mask failure (non-vacuous pipeline check)")
end

# 3. Behavioral test of lean-build-lock.sh discovery, real flock contention serialization, FD hygiene, and rc=75/76 propagation.
Dir.mktmpdir("lean-lock-hygiene-") do |outer|
  workspace = File.join(outer, "ws")
  fake_home = File.join(outer, "home")
  runner_temp = File.join(outer, "runner-temp")
  fake_bin = File.join(outer, "bin")
  lock_file = File.join(outer, "build.flock")
  events_file = File.join(outer, "events.jsonl")
  Dir.mkdir(workspace)
  Dir.mkdir(fake_home)
  Dir.mkdir(File.join(fake_home, ".claude"))
  Dir.mkdir(File.join(fake_home, ".claude/hooks"))
  Dir.mkdir(runner_temp)
  Dir.mkdir(fake_bin)

  # Stub `lake` so lock contention & FD/env hygiene run deterministically in <1s.
  stub_lake = File.join(fake_bin, "lake")
  File.write(stub_lake, <<~SH)
    #!/usr/bin/env bash
    set -euo pipefail
    python3 - "$@" <<'PY'
    import json, os, sys, time
    open_fds = []
    for fd in range(3, 64):
        try:
            os.fstat(fd)
            open_fds.append(fd)
        except OSError:
            pass
    def clock_now():
        if hasattr(time, "clock_gettime") and hasattr(time, "CLOCK_MONOTONIC"):
            return time.clock_gettime(time.CLOCK_MONOTONIC)
        return time.time()

    active_sentinel = os.environ.get("LOCK_ACTIVE_SENTINEL", "")
    overlap_detected = False
    if active_sentinel:
        try:
            sfd = os.open(active_sentinel, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(sfd)
        except FileExistsError:
            overlap_detected = True
    try:
        t0 = clock_now()
        time.sleep(float(os.environ.get("STUB_LAKE_SLEEP", "0.05")))
        t1 = clock_now()
    finally:
        if active_sentinel and not overlap_detected:
            try:
                os.unlink(active_sentinel)
            except FileNotFoundError:
                pass
    rec = {
        "argv": sys.argv[1:],
        "t0": t0,
        "t1": t1,
        "overlap_detected": overlap_detected,
        "open_fds": open_fds,
        "tmpdir": os.environ.get("TMPDIR", ""),
        "xdg_cache_home": os.environ.get("XDG_CACHE_HOME", ""),
        "git_dir": os.environ.get("GIT_DIR"),
    }
    with open(os.environ["LOCK_EVENTS_FILE"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\\n")
    print("stub lake ok:", " ".join(sys.argv[1:]))
    PY
  SH
  File.chmod(0o755, stub_lake)

  # Real fcntl.flock-backed lean-build-lock.sh placed in $HOME/.claude/hooks/lean-build-lock.sh.
  lock_hook = File.join(fake_home, ".claude/hooks/lean-build-lock.sh")
  File.write(lock_hook, <<~SH)
    #!/usr/bin/env bash
    set -euo pipefail
    python3 - "$@" <<'PY'
    import fcntl, os, subprocess, sys, time

    timeout_s = int(sys.argv[1])
    cmd = sys.argv[2:]
    if os.environ.get("SIMULATE_CAP_REFUSED") == "1":
        sys.stderr.write("capacity gate declined build\\n")
        sys.exit(76)
    if os.environ.get("SIMULATE_TRANSPORT_UNREACHABLE") == "1":
        sys.stderr.write("runner lock transport unreachable\\n")
        sys.exit(77)

    fh = open(os.environ["LOCK_FILE_PATH"], "a+", encoding="utf-8")
    deadline = time.monotonic() + timeout_s
    acquired = False
    while True:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                break
            time.sleep(0.03)

    if not acquired:
        sys.stderr.write("lock acquisition timed out\\n")
        sys.exit(75)

    # Ensure the lock FD itself is not inherited by child lake process.
    os.set_inheritable(fh.fileno(), False)
    proc = subprocess.run(cmd)
    sys.exit(proc.returncode)
    PY
  SH
  File.chmod(0o755, lock_hook)

  env = {
    "HOME" => fake_home,
    "RUNNER_TEMP" => runner_temp,
    "PATH" => "#{fake_bin}:#{ENV.fetch("PATH", "")}",
    "LOCK_FILE_PATH" => lock_file,
    "LOCK_EVENTS_FILE" => events_file,
    "GIT_DIR" => "/poisoned/git/dir"
  }

  # 3a. Inherited FD 9 from caller must be closed before lean-build-lock.sh / lake runs, and TMPDIR/XDG_CACHE_HOME must be isolated.
  File.write(events_file, "")
  leaked_io = File.open(File.join(outer, "leaked.fd"), "w+")
  begin
    out_fd, st_fd = Open3.capture2e(
      env,
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: build_script,
      chdir: workspace,
      9 => leaked_io
    )
  ensure
    leaked_io.close
  end
  assert_true(st_fd.success?, "locked stub build must succeed: #{out_fd}")
  rec = JSON.parse(File.read(events_file).lines.first)
  assert_true(rec["open_fds"] == [], "inherited FDs 3..63 must be closed before child exec, got #{rec["open_fds"].inspect}")
  assert_true(
    rec["tmpdir"] == File.join(runner_temp, "hosted-lean-build/tmp") &&
      rec["xdg_cache_home"] == File.join(runner_temp, "hosted-lean-build/xdg-cache"),
    "TMPDIR and XDG_CACHE_HOME must live under RUNNER_TEMP/hosted-lean-build, got #{rec.inspect}"
  )
  assert_true(rec["git_dir"].nil?, "ambient GIT_DIR must be scrubbed")

  # 3b. Symlinked LEAN_BUILD_LOCK_SH must be rejected (exit 2).
  sym_hook = File.join(outer, "symlink-lock.sh")
  File.symlink(lock_hook, sym_hook)
  _sym_out, sym_st = Open3.capture2e(
    env.merge("LEAN_BUILD_LOCK_SH" => sym_hook),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(!sym_st.success? && sym_st.exitstatus == 2, "symlinked LEAN_BUILD_LOCK_SH must exit 2")

  # 3c. Contention timeout when lock is already held -> exact exit code 75 (EX_TEMPFAIL).
  File.open(lock_file, File::RDWR | File::CREAT, 0o644) do |held|
    held.flock(File::LOCK_EX | File::LOCK_NB)
    out_75, st_75 = Open3.capture2e(
      env.merge("LOCK_TIMEOUT_SECONDS" => "1"),
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: build_script,
      chdir: workspace
    )
    assert_true(
      st_75.exitstatus == 75 && out_75.include?("EX_TEMPFAIL=75"),
      "held lock must propagate exit code 75 and diagnostic, got status=#{st_75.exitstatus} out=#{out_75.inspect}"
    )

    # LOCK_TIMEOUT_SECONDS=0 explicitly disables the lock wrapper.
    out_0, st_0 = Open3.capture2e(
      env.merge("LOCK_TIMEOUT_SECONDS" => "0"),
      "bash", "--noprofile", "--norc", "-e",
      stdin_data: build_script,
      chdir: workspace
    )
    assert_true(st_0.success?, "LOCK_TIMEOUT_SECONDS=0 must bypass lock wrapper: #{out_0}")
  end

  # 3d. Capacity refusal -> exact exit code 76 (CAP_REFUSED), transport unreachable -> exact exit code 77.
  out_76, st_76 = Open3.capture2e(
    env.merge("SIMULATE_CAP_REFUSED" => "1"),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(
    st_76.exitstatus == 76 && out_76.include?("CAP_REFUSED=76"),
    "capacity gate refusal must propagate exit code 76, got status=#{st_76.exitstatus} out=#{out_76.inspect}"
  )

  out_77, st_77 = Open3.capture2e(
    env.merge("SIMULATE_TRANSPORT_UNREACHABLE" => "1"),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(
    st_77.exitstatus == 77 && out_77.include?("rc=77"),
    "lock transport failure must propagate exit code 77, got status=#{st_77.exitstatus} out=#{out_77.inspect}"
  )

  # 3d2. Multiline LAKE_TARGETS passes all targets across lines to lake build.
  File.write(events_file, "")
  out_ml, st_ml = Open3.capture2e(
    env.merge("LAKE_TARGETS" => "TargetA TargetB\n  TargetC  \n"),
    "bash", "--noprofile", "--norc", "-e",
    stdin_data: build_script,
    chdir: workspace
  )
  assert_true(st_ml.success?, "multiline LAKE_TARGETS must succeed: #{out_ml}")
  ml_rec = JSON.parse(File.read(events_file).lines.first)
  assert_true(
    ml_rec["argv"] == %w[build TargetA TargetB TargetC],
    "multiline LAKE_TARGETS must forward every target token across lines, got #{ml_rec["argv"].inspect}"
  )

  # 3e. Two concurrent invocations serialize without overlapping critical sections.
  ws_a = File.join(outer, "ws-a")
  ws_b = File.join(outer, "ws-b")
  active_sentinel = File.join(outer, "active.sentinel")
  Dir.mkdir(ws_a)
  Dir.mkdir(ws_b)
  File.write(events_file, "")
  par_env = env.merge(
    "STUB_LAKE_SLEEP" => "0.25",
    "LOCK_TIMEOUT_SECONDS" => "10",
    "LOCK_ACTIVE_SENTINEL" => active_sentinel
  )
  threads = [ws_a, ws_b].map do |ws|
    Thread.new do
      Open3.capture2e(par_env, "bash", "--noprofile", "--norc", "-e", stdin_data: build_script, chdir: ws)
    end
  end
  results = threads.map(&:value)
  results.each_with_index do |(out_p, st_p), idx|
    assert_true(st_p.success?, "parallel build #{idx} failed: #{out_p}")
  end
  spans = File.read(events_file).lines.map { |l| JSON.parse(l) }.sort_by { |r| r.fetch("t0") }
  assert_true(spans.size == 2, "expected 2 recorded builds, got #{spans.size}")
  assert_true(
    spans.none? { |r| r["overlap_detected"] } && spans[1].fetch("t0") >= spans[0].fetch("t1") - 0.005,
    "concurrent builds must serialize under lean-build-lock.sh without overlap, got #{spans.inspect}"
  )
end

puts "Lean build contract passed: RUNNER_TEMP isolation, lean-action SHA pin, zero inline expression interpolation, lean-build-lock.sh contention/FD/rc hygiene, and pipefail propagation."
