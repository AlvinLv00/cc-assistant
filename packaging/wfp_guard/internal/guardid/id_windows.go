package guardid

import (
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Global identifies the existing persistent CC Assistant WFP sublayer.
var Global = wf.SublayerID(windows.GUID{Data1: 0x4a802994, Data2: 0x03ca, Data3: 0x4181,
	Data4: [8]byte{0x89, 0x06, 0x9d, 0x09, 0xbd, 0xa8, 0xa0, 0xe3}})
