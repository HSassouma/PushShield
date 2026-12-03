//go:build windows

package perf

import (
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type processMemoryCounters struct {
	cb                      uint32
	pageFaultCount          uint32
	peakWorkingSetSize      uintptr
	workingSetSize          uintptr
	quotaPeakPagedPoolUsage uintptr
	quotaPagedPoolUsage     uintptr
	quotaPeakNonPagedUsage  uintptr
	quotaNonPagedPoolUsage  uintptr
	pagefileUsage           uintptr
	peakPagefileUsage       uintptr
}

const (
	processQueryInformation = 0x0400
	processVMRead           = 0x0010
)

var getProcessMemoryInfo = syscall.NewLazyDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

// startPeakSampler polls a child's peak working set until stop is called.
// GetProcessMemoryInfo reports the peak itself, so sampling near exit is
// enough; polling keeps the number valid even for short-lived processes.
func startPeakSampler(p *os.Process) func() (uint64, bool) {
	var peak atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		handle, err := syscall.OpenProcess(processQueryInformation|processVMRead, false, uint32(p.Pid))
		if err != nil {
			return
		}
		defer syscall.CloseHandle(handle)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			var c processMemoryCounters
			c.cb = uint32(unsafe.Sizeof(c))
			if r, _, _ := getProcessMemoryInfo.Call(uintptr(handle), uintptr(unsafe.Pointer(&c)), unsafe.Sizeof(c)); r != 0 {
				if v := uint64(c.peakWorkingSetSize); v > peak.Load() {
					peak.Store(v)
				}
			}
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	var once sync.Once
	return func() (uint64, bool) {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
		v := peak.Load()
		return v, v > 0
	}
}
