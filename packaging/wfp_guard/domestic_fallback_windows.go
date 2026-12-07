package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type domesticFallback struct {
	Core   string          `json:"core"`
	Port   uint16          `json:"port"`
	Config json.RawMessage `json:"config"`
}

func (f *domesticFallback) start(ctx context.Context, token string) (func(), error) {
	if f.Port < 1024 || !filepath.IsAbs(f.Core) || !strings.EqualFold(filepath.Base(f.Core), "xray.exe") || len(f.Config) == 0 {
		return nil, errors.New("固定代理预备配置无效")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	jobInfo := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	jobInfo.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobInfo)), uint32(unsafe.Sizeof(jobInfo))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	cmd := exec.CommandContext(ctx, f.Core, "run", "-c", "stdin:", "-format", "json")
	cmd.Dir = filepath.Dir(f.Core)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	input, err := cmd.StdinPipe()
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		windows.CloseHandle(job)
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	stop := func() {
		input.Close()
		windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		<-done
	}
	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, handle)
		windows.CloseHandle(handle)
	}
	if err == nil {
		_, err = input.Write(f.Config)
	}
	input.Close()
	if err != nil {
		stop()
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp4", f.address(), 200*time.Millisecond)
		if err == nil {
			conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			err = fixedAuthentication(conn, token)
			conn.Close()
			if err == nil {
				return stop, nil
			}
		}
		select {
		case <-done:
			stop()
			return nil, errors.New("Xray 未载入固定代理备用配置")
		case <-time.After(80 * time.Millisecond):
		}
	}
	stop()
	return nil, errors.New("本机固定代理备用端口未就绪")
}

func (f *domesticFallback) address() string {
	return "127.0.0.1:" + strconv.Itoa(int(f.Port))
}

func fixedAuthentication(conn net.Conn, token string) error {
	auth := []byte{1, byte(len("cc-domestic"))}
	auth = append(auth, "cc-domestic"...)
	auth = append(auth, byte(len(token)))
	auth = append(auth, token...)
	for _, stage := range []struct{ request, response []byte }{
		{[]byte{5, 1, 2}, []byte{5, 2}},
		{auth, []byte{1, 0}},
	} {
		if _, err := conn.Write(stage.request); err != nil {
			return err
		}
		reply, err := readBytes(conn, 2)
		if err != nil || !bytes.Equal(reply, stage.response) {
			return errors.New("固定代理握手失败")
		}
	}
	return nil
}

func (r *domesticRelay) fixedConnect(ctx context.Context, name string, port uint16) (net.Conn, error) {
	var destination []byte
	if ip, err := netip.ParseAddr(name); err == nil {
		ip = ip.Unmap()
		family := byte(4)
		if ip.Is4() {
			family = 1
		}
		destination = append([]byte{family}, ip.AsSlice()...)
	} else if len(name) > 0 && len(name) <= 255 {
		destination = append([]byte{3, byte(len(name))}, name...)
	} else {
		return nil, errors.New("固定代理的目的地无效")
	}
	request := append([]byte{5, 1, 0}, destination...)
	request = binary.BigEndian.AppendUint16(request, port)
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp4", r.plan.Fallback.address())
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := fixedAuthentication(conn, r.plan.Token); err != nil {
		return nil, err
	}
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	header, err := readBytes(conn, 4)
	if err != nil || header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return nil, errors.New("固定代理未接受连接")
	}
	size := 0
	switch header[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		length, err := readBytes(conn, 1)
		if err != nil {
			return nil, err
		}
		size = int(length[0])
	default:
		return nil, errors.New("固定代理回复无效")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(size+2)); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}
