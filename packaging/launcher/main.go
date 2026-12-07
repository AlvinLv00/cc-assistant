package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed all:app
var application embed.FS

var version = "dev"

func python() (string, error) {
	candidates := []string{"python3"}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/opt/homebrew/bin/python3", "/usr/local/bin/python3",
			"/Library/Frameworks/Python.framework/Versions/Current/bin/python3")
	}
	for _, candidate := range candidates {
		path, err := exec.LookPath(candidate)
		if err == nil && exec.Command(path, "-c", "import sys, tkinter; assert sys.version_info >= (3,10)").Run() == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("CC Assistant requires Python 3.10 or newer with Tk. Install Python and Tk, then open the assistant again.")
}

func extract(root string) error {
	return fs.WalkDir(application, "app", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative := strings.TrimPrefix(strings.TrimPrefix(name, "app"), "/")
		file := filepath.Join(root, filepath.FromSlash(relative))
		if entry.IsDir() {
			return os.MkdirAll(file, 0700)
		}
		contents, err := application.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(file, contents, 0600)
	})
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("CC Assistant %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	if len(os.Args) == 2 && os.Args[1] == "--verify" {
		for _, name := range []string{"app/assistant_exe.py", "app/portable_panel.py", "app/proxy_profiles.py", "app/yaml/__init__.py"} {
			if _, err := application.ReadFile(name); err != nil {
				return err
			}
		}
		return nil
	}
	interpreter, err := python()
	if err != nil {
		return err
	}
	root, err := os.MkdirTemp("", "cc-assistant-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	if err := extract(root); err != nil {
		return err
	}
	command := exec.Command(interpreter, "-I", "-B", "-c", "import runpy, sys; sys.path.insert(0, sys.argv[1]); runpy.run_path(sys.argv[1] + '/assistant_exe.py', run_name='__main__')", root)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	return command.Run()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if runtime.GOOS == "darwin" {
			_ = exec.Command("/usr/bin/osascript", "-e", `display alert "CC Assistant" message "Check that Python 3.10+ with Tk is available, then start the assistant again."`).Run()
		}
		os.Exit(1)
	}
}
