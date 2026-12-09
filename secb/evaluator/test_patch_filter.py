from secb.evaluator.eval_instances import strip_build_artifacts

SRC = (
    "diff --git a/src/parser.c b/src/parser.c\n"
    "index 111..222 100644\n--- a/src/parser.c\n+++ b/src/parser.c\n"
    "@@ -10,3 +10,4 @@\n int a;\n+int b;\n"
)
OBJ = (
    "diff --git a/build/parser.o b/build/parser.o\n"
    "index 333..444 100644\n--- a/build/parser.o\n+++ b/build/parser.o\n"
    "@@ -1 +1 @@\n-x\n+y\n"
)
CMAKE = (
    "diff --git a/CMakeFiles/foo.dir/x.c.o b/CMakeFiles/foo.dir/x.c.o\n"
    "new file mode 100644\n--- /dev/null\n+++ b/CMakeFiles/foo.dir/x.c.o\n"
    "@@ -0,0 +1 @@\n+junk\n"
)


def test_keeps_source_drops_artifacts():
    out = strip_build_artifacts(SRC + OBJ + CMAKE)
    assert "src/parser.c" in out
    assert "build/parser.o" not in out
    assert "CMakeFiles" not in out


def test_empty_and_all_artifact_are_safe():
    assert strip_build_artifacts("") == ""
    assert strip_build_artifacts(OBJ + CMAKE) == ""
    assert strip_build_artifacts(SRC) == SRC
