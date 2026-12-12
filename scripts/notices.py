"""Bundle dependency notices without leaking module cache paths."""
from pathlib import Path
import subprocess

modules = subprocess.check_output([
    "go", "list", "-deps", "-f",
    "{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}",
    "./cmd/kova"
], text=True)
for line in sorted(set(modules.splitlines())):
    if not line or line.startswith("github.com/beaglemoo/kova "):
        continue
    name, version, root = line.split(" ", 2)
    print("\n", name, version)
    for path in sorted(Path(root).iterdir()):
        if path.is_file() and path.name.lower().startswith(("licen", "notice", "copying", "copyright")):
            print(path.name)
            print(path.read_text(errors="replace"))
