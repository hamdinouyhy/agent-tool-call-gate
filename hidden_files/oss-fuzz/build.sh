#!/bin/bash -eu
# OSS-Fuzz build.sh for agent-tool-call-gate (PREP ONLY, not submitted).
# Follows the annotated Python example in the OSS-Fuzz guide:
# https://google.github.io/oss-fuzz/getting-started/new-project-guide/python-lang/
#
# Layout: this file, Dockerfile and project.yaml live in the OSS-Fuzz
# project directory (google/oss-fuzz/projects/agent-tool-call-gate/).
# The fuzz target itself lives in THIS repo at
# hidden_files/oss-fuzz/gate_evaluate_fuzzer.py and is found by the
# find loop below after the clone in the Dockerfile.
#
# The project is pure Python (no C extensions), so per the guide's
# note the LD_PRELOAD line is omitted from the execution wrapper:
# preloading the sanitizer library is not required and can cause
# startup crashes for pure-Python targets.

# Build and install project (using current CFLAGS, CXXFLAGS).
pip3 install .

# Bundle the default policy next to the fuzzer: the target resolves it
# via sys._MEIPASS when frozen (see gate_evaluate_fuzzer.py).
POLICY_DATA="policies/default.yaml:."

# Build fuzzers into $OUT.
for fuzzer in $(find $SRC -name '*_fuzzer.py'); do
  fuzzer_basename=$(basename -s .py $fuzzer)
  fuzzer_package=${fuzzer_basename}.pkg

  # To avoid issues with Python version conflicts, or changes in
  # environment over time on the OSS-Fuzz bots, we use pyinstaller to
  # create a standalone package. Though not necessarily required for
  # reproducing issues, this is required to keep fuzzers working
  # properly in OSS-Fuzz.
  pyinstaller --distpath $OUT --onefile --name $fuzzer_package \
    --add-data "$POLICY_DATA" $fuzzer

  # Create execution wrapper. This helper script is what OSS-Fuzz will
  # actually execute, so it is always required.
  echo "#!/bin/sh
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
ASAN_OPTIONS=\$ASAN_OPTIONS:symbolize=1:external_symbolizer_path=\$this_dir/llvm-symbolizer:detect_leaks=0 \
\$this_dir/$fuzzer_package \$@" > $OUT/$fuzzer_basename

  chmod +x $OUT/$fuzzer_basename
done
