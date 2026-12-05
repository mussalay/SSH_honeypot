"""In-memory Linux-like terminal. This module never invokes a host shell."""
import posixpath
import shlex
import time

from llm import TextLLM


class VirtualTerminal:
    def __init__(self):
        self.cwd = "/root"
        self.fs = {"/": None, "/root": None, "/etc": None, "/tmp": None, "/home": None,
                   "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000::/home/analyst:/bin/bash",
                   "/etc/hostname": "edge-node", "/root/readme.txt": "Local synthetic honeypot. All files are virtual."}
        self.history = []
        self.llm = TextLLM()

    def path(self, name):
        if name == "~" or name.startswith("~/"):
            name = "/root" + name[1:]
        return "/" + posixpath.normpath(posixpath.join(self.cwd, name)).lstrip("/")

    def execute(self, command, mode="Standard", real=False):
        start = time.perf_counter()
        if len(command) > 2000:
            return {"text": "Input exceeds 2000 characters.", "source": "policy", "latency_ms": 0., "cached": False, "success": False}
        prompt = f"root@edge-node:{self.cwd}# {command}"
        result = {"text": "", "source": "simulator", "cached": False, "success": True}
        try:
            parts = shlex.split(command)
            if not parts:
                return {**result, "latency_ms": 0.}
            op, args = parts[0], parts[1:]
            if any(token in command for token in (";", "|", "&&", "`", "$(", ">", "\n")):
                result["text"] = "Shell operators are disabled in this simulator."
                result["success"] = False
            elif op == "clear":
                self.history.clear()
            elif op == "help":
                result["text"] = "whoami pwd ls cd cat uname hostname id mkdir touch rm help clear\nAll paths and commands are virtual."
            elif op == "whoami":
                result["text"] = "root"
            elif op == "pwd":
                result["text"] = self.cwd
            elif op == "uname":
                result["text"] = "Linux edge-node 6.1.0-synthetic x86_64 GNU/Linux"
            elif op == "hostname":
                result["text"] = "edge-node"
            elif op == "id":
                result["text"] = "uid=0(root) gid=0(root) groups=0(root)"
            elif op == "cd":
                target = self.path(args[0] if args else "/root")
                if target not in self.fs or self.fs[target] is not None:
                    raise ValueError("cd: no such directory")
                self.cwd = target
            elif op == "ls":
                target = self.path(next((a for a in args if not a.startswith("-")), "."))
                if target not in self.fs:
                    raise ValueError("ls: no such file or directory")
                result["text"] = ("  ".join(sorted(posixpath.basename(p) + ("/" if v is None else "") for p, v in self.fs.items()
                                                   if p != target and posixpath.dirname(p) == target))
                                  if self.fs[target] is None else posixpath.basename(target))
            elif op == "cat":
                if not args:
                    raise ValueError("cat: specify a virtual file")
                contents = []
                for arg in args:
                    target = self.path(arg)
                    if target not in self.fs or self.fs[target] is None:
                        raise ValueError("cat: no such virtual file")
                    contents.append(self.fs[target])
                result["text"] = "\n".join(contents)
            elif op in ("mkdir", "touch", "rm"):
                names = [a for a in args if not a.startswith("-")]
                if not names:
                    raise ValueError(f"{op}: missing operand")
                for name in names:
                    target = self.path(name)
                    if target in ("/", "/root", "/etc", "/tmp", "/home"):
                        raise ValueError(f"{op}: protected virtual directory")
                    if op == "rm":
                        if target not in self.fs:
                            if "-f" in args or "-rf" in args:
                                continue
                            raise ValueError("rm: no such virtual file")
                        children = [p for p in self.fs if p.startswith(target + "/")]
                        if self.fs[target] is None and not any("r" in a for a in args if a.startswith("-")):
                            raise ValueError("rm: is a directory (use -r)")
                        if self.cwd == target or self.cwd.startswith(target + "/"):
                            raise ValueError("rm: current virtual directory is in use")
                        for p in children + [target]:
                            del self.fs[p]
                    else:
                        parent = posixpath.dirname(target)
                        if op == "mkdir" and "-p" in args:
                            ancestor = ""
                            for component in parent.strip("/").split("/"):
                                ancestor += "/" + component
                                if ancestor in self.fs and self.fs[ancestor] is not None:
                                    raise ValueError("mkdir: parent is a file")
                                self.fs[ancestor] = None
                        if parent not in self.fs or self.fs[parent] is not None:
                            raise ValueError(f"{op}: parent directory does not exist")
                        if target in self.fs:
                            if op == "mkdir" and "-p" not in args:
                                raise ValueError("mkdir: file exists")
                            if (op == "mkdir") != (self.fs[target] is None):
                                raise ValueError(f"{op}: conflicting file type")
                        else:
                            if len(self.fs) >= 500:
                                raise ValueError("Virtual filesystem limit reached")
                            self.fs[target] = None if op == "mkdir" else ""
            elif mode == "LLM Mode":
                self.llm.mode = "Real" if real else "Mock"
                result = self.llm.ask(command, context=f"cwd={self.cwd}; hostname=edge-node")
            else:
                result["text"] = f"bash: {op}: command not found"
                result["success"] = False
        except ValueError as exc:
            result["text"] = str(exc)
            result["success"] = False
        result.setdefault("success", result["source"] != "policy")
        result.setdefault("latency_ms", round((time.perf_counter() - start) * 1000, 3))
        if command.strip() != "clear":
            self.history.append({"prompt": prompt, **result})
            self.history = self.history[-200:]
        return result
