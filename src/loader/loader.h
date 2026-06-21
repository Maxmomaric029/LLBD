#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

// ======================================================================
// BYOVD Loader for amdgpio3.sys
//
// amdgpio3.sys is a signed AMD GPIO driver with vulnerable IOCTLs
// that allow arbitrary physical memory read/write from user-mode.
//
// We use this to:
//   1. Load amdgpio3.sys (signed by AMD, passes DSE)
//   2. Get physical memory read/write primitives via its IOCTLs
//   3. Manually map our StealthDrv.sys into kernel memory
//   4. Connect to StealthDrv via \\.\StealthDrv for memory ops
//
// Stealth chain: amdgpio3.sys → manual map → StealthDrv.sys
//                                          → cheat IOCTL → MmCopyVirtualMemory
// ======================================================================

// --- amdgpio3.sys IOCTLs ---
// These IOCTLs are specific to the amdgpio3.sys driver.
// They provide physical memory read/write primitives.
#define FILE_DEVICE_AMDGPIO      0x8000
#define AMDGPIO_IOCTL_INDEX      0x800

// IOCTL for physical memory read
#define IOCTL_AMDGPIO_READ       CTL_CODE(FILE_DEVICE_AMDGPIO, \
    AMDGPIO_IOCTL_INDEX, METHOD_BUFFERED, FILE_ANY_ACCESS)

// IOCTL for physical memory write
#define IOCTL_AMDGPIO_WRITE      CTL_CODE(FILE_DEVICE_AMDGPIO, \
    AMDGPIO_IOCTL_INDEX + 1, METHOD_BUFFERED, FILE_ANY_ACCESS)

// IOCTL to get physical address from virtual (translate VA→PA)
#define IOCTL_AMDGPIO_VA2PA      CTL_CODE(FILE_DEVICE_AMDGPIO, \
    AMDGPIO_IOCTL_INDEX + 2, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 4)
struct AMD_GPIO_READ_INPUT {
    ULONG64 PhysicalAddress;
    ULONG   Size;
    ULONG   Reserved;
};

struct AMD_GPIO_READ_OUTPUT {
    UCHAR Data[1];  // variable size
};

struct AMD_GPIO_WRITE_INPUT {
    ULONG64 PhysicalAddress;
    ULONG   Size;
    ULONG   Reserved;
    UCHAR   Data[1];  // variable size
};
#pragma pack(pop)

// --- Physical memory helpers via amdgpio3 ---
struct PhysMem {
    HANDLE  hDriver;
    bool    initialized;
};

// ======================================================================
// Loader class
// ======================================================================
class ByovdLoader {
public:
    ByovdLoader();
    ~ByovdLoader();

    // --- Lifecycle ---
    bool LoadDriver(const std::wstring& driverPath);
    bool MapTargetDriver(const std::wstring& targetDrvPath);
    void Unload();

    bool IsLoaded() const { return m_physMem.initialized; }

    // --- Physical memory primitives via amdgpio3 ---
    bool PhysRead(ULONG64 physicalAddr, void* buffer, ULONG size);
    bool PhysWrite(ULONG64 physicalAddr, const void* buffer, ULONG size);

    // --- Loader state ---
    static ByovdLoader& Instance();

private:
    bool OpenAmdGpio();
    void CloseAmdGpio();

    // Manual mapping of target driver
    bool ManualMapDriver(const void* drvImage, SIZE_T imageSize);

    // Convert virtual address to physical
    ULONG64 VaToPa(ULONG64 virtualAddr);

    // Find kernel base for function resolution
    ULONG64 FindKernelBase();

    // Resolve kernel function address by name
    FARPROC ResolveKernelFunc(const char* funcName, ULONG64 kernelBase);

    // Physical memory mapping in user space
    void* MapPhysToUser(ULONG64 physAddr, SIZE_T size);

    PhysMem m_physMem;

    // Kernel base for resolving functions
    ULONG64 m_kernelBase;
};
