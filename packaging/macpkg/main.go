package main

import (
	"debug/macho"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/deploymenttheory/go-macos-pkg/pkg/flatpkg"
)

const executable = "CC Assistant.app/Contents/MacOS/CC Assistant"

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: macpkg OUTPUT ROOT VERSION")
	}
	filename, root, version := os.Args[1], os.Args[2], os.Args[3]
	out, err := os.Create(filename)
	check(err)
	_, err = flatpkg.BuildComponent(flatpkg.ComponentOptions{
		Root: root, Identifier: "com.alvinlv.ccassistant", Version: version,
		InstallLocation: "/Applications", Compression: flatpkg.CompressionGzip, NoBundleRelocation: true,
		FileModes: map[string]uint32{"./" + executable: 0755},
	}, out)
	check(err)
	check(out.Close())
	archive, err := flatpkg.Open(filename)
	check(err)
	defer archive.Close()
	if len(archive.Components) != 1 {
		log.Fatal("expected exactly one macOS component")
	}
	component := archive.Components[0]
	reader, _, closePayload, err := component.OpenPayloadCPIO()
	check(err)
	defer closePayload.Close()
	for {
		header, err := reader.Next()
		if err == io.EOF {
			log.Fatal("application executable missing from payload")
		}
		check(err)
		if strings.TrimPrefix(header.Name, "./") == executable {
			if header.Mode&0111 == 0 {
				log.Fatal("application mode does not permit launch")
			}
			break
		}
	}
	fat, err := macho.OpenFat(root + "/" + executable)
	check(err)
	defer fat.Close()
	if len(fat.Arches) != 2 || fat.Arches[0].Cpu != macho.CpuAmd64 || fat.Arches[1].Cpu != macho.CpuArm64 {
		log.Fatal("expected Intel and Apple Silicon Mach-O slices")
	}
	fmt.Println("Verified macOS package payload, executable permissions, and both architectures")
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
