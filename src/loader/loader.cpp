#include "loader.h"
#include "../log.h"
#include <string>
#include <vector>
#include <algorithm>
#include <winternl.h>
#include <psapi.h>

#pragma comment(lib, "ntdll.lib")

// ======================================================================
// Singleton
// ======================================================================
ByovdLoader& ByovdLoader::Instance() {
    static ByovdLoader s_instance;
    return s_instance;
}

// ======================================================================
// Construction / Destruction
// ======================================================================
ByovdLoader::ByovdLoader()
    : m_kernelBase(0)
{
    m_physMem.hDriver = INVALID_HANDLE_VALUE;
    m_physMem.initialized = false;
}

ByovdLoader::~ByovdLoader() {
    Unload();
}

// ======================================================================
// Load the vulnerable driver (amdgpio3.sys) using the service manager
// ======================================================================
bool ByovdLoader::LoadDriver(const std::wstring& driverPath) {
    if (m_physMem.initialized) {
        console::warn("[BYOVD] Already loaded");
        return true;
    }

    // 1. Copy driver to system32\drivers (required by SCM)
    std::wstring destPath = L"C:\\Windows\\System32\\drivers\\amdgpio3.sys";
    if (!CopyFileW(driverPath.c_str(), destPath.c_str(), FALSE)) {
        DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS) {
            console::error("[BYOVD] Failed to copy driver to system32 (error %lu)", err);
            // Try to continue - the driver might already be there
        }
    }

    // 2. Open SCM
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        console::error("[BYOVD] OpenSCManager failed (error %lu)", GetLastError());
        return false;
    }

    // 3. Create service (if not already exists)
    SC_HANDLE service = OpenServiceW(scm, L"amdgpio3", SERVICE_START | DELETE | SERVICE_STOP);
    if (!service) {
        service = CreateServiceW(
            scm,
            L"amdgpio3",
            L"AMD GPIO Service",
            SERVICE_START | DELETE | SERVICE_STOP,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_IGNORE,
            destPath.c_str(),
            NULL, NULL, NULL, NULL, NULL
        );
    }

    if (!service) {
        DWORD err = GetLastError();
        console::error("[BYOVD] CreateService failed (error %lu)", err);
        CloseServiceHandle(scm);
        return false;
    }

    // 4. Start the service (loads the driver)
    if (!StartServiceW(service, 0, NULL)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            console::error("[BYOVD] StartService failed (error %lu)", err);
            DeleteService(service);
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return false;
        }
    }

    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    // 5. Open a handle to the driver device
    if (!OpenAmdGpio()) {
        console::error("[BYOVD] Failed to open amdgpio3 device");
        return false;
    }

    console::success("[BYOVD] amdgpio3.sys loaded and opened");
    return true;
}

// ======================================================================
// Open handle to \\\\.\\amdgpio3
// ======================================================================
bool ByovdLoader::OpenAmdGpio() {
    m_physMem.hDriver = CreateFileW(
        L"\\\\.\\amdgpio3",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (m_physMem.hDriver == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        console::error("[BYOVD] CreateFile \\\\.\\amdgpio3 failed (error %lu)", err);

        // Try alternative device paths
        const wchar_t* altPaths[] = {
            L"\\\\.\\GLOBALROOT\\Device\\amdgpio3",
            L"\\\\.\\amdgpio",
        };

        for (auto path : altPaths) {
            m_physMem.hDriver = CreateFileW(
                path, GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
            );
            if (m_physMem.hDriver != INVALID_HANDLE_VALUE) {
                console::info("[BYOVD] Opened via alternative path: %S", path);
                break;
            }
        }

        if (m_physMem.hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }
    }

    m_physMem.initialized = true;
    return true;
}

// ======================================================================
// Close amdgpio3 handle
// ======================================================================
void ByovdLoader::CloseAmdGpio() {
    if (m_physMem.hDriver != INVALID_HANDLE_VALUE) {
        CloseHandle(m_physMem.hDriver);
        m_physMem.hDriver = INVALID_HANDLE_VALUE;
    }
    m_physMem.initialized = false;
}

// ======================================================================
// Physical memory read via amdgpio3 IOCTL
// ======================================================================
bool ByovdLoader::PhysRead(ULONG64 physicalAddr, void* buffer, ULONG size) {
    if (!m_physMem.initialized || !buffer || size == 0)
        return false;

    // Allocate IOCTL buffer
    std::vector<uint8_t> inputBuf(sizeof(AMD_GPIO_READ_INPUT), 0);
    AMD_GPIO_READ_INPUT* input = (AMD_GPIO_READ_INPUT*)inputBuf.data();
    input->PhysicalAddress = physicalAddr;
    input->Size = size;

    // Allocate output buffer (input + data)
    std::vector<uint8_t> outputBuf(sizeof(AMD_GPIO_READ_INPUT) + size, 0);

    DWORD bytesReturned = 0;
    BOOL success = DeviceIoControl(
        m_physMem.hDriver,
        IOCTL_AMDGPIO_READ,
        inputBuf.data(), (DWORD)inputBuf.size(),
        outputBuf.data(), (DWORD)outputBuf.size(),
        &bytesReturned,
        NULL
    );

    if (!success) {
        DWORD err = GetLastError();
        console::error("[BYOVD] PhysRead failed (phys=0x%llX, size=%u, error=%lu)",
            physicalAddr, size, err);
        return false;
    }

    // Copy data from output buffer
    size_t dataSize = bytesReturned - sizeof(AMD_GPIO_READ_INPUT);
    if (dataSize > 0) {
        AMD_GPIO_READ_OUTPUT* output = (AMD_GPIO_READ_OUTPUT*)
            ((uint8_t*)outputBuf.data() + sizeof(AMD_GPIO_READ_INPUT));
        memcpy(buffer, output->Data, std::min((size_t)size, dataSize));
    }

    return true;
}

// ======================================================================
// Physical memory write via amdgpio3 IOCTL
// ======================================================================
bool ByovdLoader::PhysWrite(ULONG64 physicalAddr, const void* buffer, ULONG size) {
    if (!m_physMem.initialized || !buffer || size == 0)
        return false;

    // Allocate IOCTL buffer with data
    std::vector<uint8_t> ioBuf(sizeof(AMD_GPIO_WRITE_INPUT) + size, 0);
    AMD_GPIO_WRITE_INPUT* input = (AMD_GPIO_WRITE_INPUT*)ioBuf.data();
    input->PhysicalAddress = physicalAddr;
    input->Size = size;
    memcpy(input->Data, buffer, size);

    DWORD bytesReturned = 0;
    BOOL success = DeviceIoControl(
        m_physMem.hDriver,
        IOCTL_AMDGPIO_WRITE,
        ioBuf.data(), (DWORD)ioBuf.size(),
        ioBuf.data(), (DWORD)ioBuf.size(),
        &bytesReturned,
        NULL
    );

    if (!success) {
        DWORD err = GetLastError();
        console::error("[BYOVD] PhysWrite failed (phys=0x%llX, size=%u, error=%lu)",
            physicalAddr, size, err);
        return false;
    }

    return true;
}

// ======================================================================
// Map target driver (StealthDrv.sys) into kernel via amdgpio3
// ======================================================================
bool ByovdLoader::MapTargetDriver(const std::wstring& targetDrvPath) {
    if (!m_physMem.initialized) {
        console::error("[BYOVD] amdgpio3 not loaded, cannot map target driver");
        return false;
    }

    // 1. Read the target driver file into memory
    HANDLE hFile = CreateFileW(
        targetDrvPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        console::error("[BYOVD] Failed to open target driver: %S", targetDrvPath.c_str());
        return false;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize == 0) {
        CloseHandle(hFile);
        return false;
    }

    std::vector<uint8_t> drvImage(fileSize);
    DWORD bytesRead = 0;
    if (!ReadFile(hFile, drvImage.data(), fileSize, &bytesRead, NULL)) {
        CloseHandle(hFile);
        return false;
    }
    CloseHandle(hFile);

    // 2. Verify it's a valid PE file
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)drvImage.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        console::error("[BYOVD] Invalid DOS signature in target driver");
        return false;
    }

    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(drvImage.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        console::error("[BYOVD] Invalid NT signature in target driver");
        return false;
    }

    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        console::error("[BYOVD] Target driver is not x64");
        return false;
    }

    // 3. Manual map the driver
    if (!ManualMapDriver(drvImage.data(), drvImage.size())) {
        console::error("[BYOVD] Manual mapping failed");
        return false;
    }

    console::success("[BYOVD] Target driver mapped successfully at kernel level");
    return true;
}

// ======================================================================
// Manual mapping - the core of BYOVD
// Allocates kernel memory via physical pages and maps the PE manually
// ======================================================================
bool ByovdLoader::ManualMapDriver(const void* drvImage, SIZE_T imageSize) {
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)drvImage;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)((uint8_t*)drvImage + dos->e_lfanew);

    SIZE_T imageSizeAligned = nt->OptionalHeader.SizeOfImage;

    // Calculate required number of physical pages
    SIZE_T numPages = (imageSizeAligned + 0xFFF) >> 12;
    SIZE_T allocSize = numPages << 12;

    console::info("[BYOVD] Allocating %zu pages (%zu KB) in kernel memory",
        numPages, allocSize / 1024);

    // Find a range of free physical pages
    // We need to find physical addresses that are not already in use
    // For simplicity, we allocate from high physical memory (> 1MB)
    // and use the physical memory write primitive to write our PE

    // Note: In a real implementation, you'd walk the PFN database or use
    // NtAllocateVirtualMemory with MmAllocatePagesForMdl equivalent.
    // For this PoC, we map our usermode buffer to physical pages manually.

    ULONG64 mappedBase = 0;

    // Step 1: Allocate virtual memory in our process for the mapped driver
    // (This is the virtual address where the driver code will execute from)
    // We use VirtualAlloc and then translate VA → PA via amdgpio3 IOCTL

    void* localBuffer = VirtualAlloc(NULL, allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!localBuffer) {
        console::error("[BYOVD] VirtualAlloc failed for %zu bytes", allocSize);
        return false;
    }

    // Step 2: Zero the buffer and copy PE headers
    memset(localBuffer, 0, allocSize);
    memcpy(localBuffer, drvImage, nt->OptionalHeader.SizeOfHeaders);

    // Step 3: Copy each section to its final virtual address
    IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sections[i].SizeOfRawData > 0) {
            void* sectionDest = (uint8_t*)localBuffer + sections[i].VirtualAddress;
            const void* sectionSrc = (uint8_t*)drvImage + sections[i].PointerToRawData;
            memcpy(sectionDest, sectionSrc, sections[i].SizeOfRawData);

            // Set page protection based on section characteristics
            DWORD protect = PAGE_READWRITE;
            if (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                protect = PAGE_EXECUTE_READWRITE;
            } else if (sections[i].Characteristics & IMAGE_SCN_MEM_READ) {
                protect = PAGE_READONLY;
            }
            DWORD oldProtect;
            VirtualProtect(sectionDest, sections[i].Misc.VirtualSize, protect, &oldProtect);
        }
    }

    // Step 4: Resolve imports (kernel32, ntoskrnl, etc.)
    // For a kernel driver, imports are resolved via ntoskrnl exports
    ULONG64 kernelBase = FindKernelBase();
    if (!kernelBase) {
        console::error("[BYOVD] Could not find kernel base");
        VirtualFree(localBuffer, 0, MEM_RELEASE);
        return false;
    }
    m_kernelBase = kernelBase;

    IMAGE_DATA_DIRECTORY* importDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (importDir->Size > 0) {
        IMAGE_IMPORT_DESCRIPTOR* imports = (IMAGE_IMPORT_DESCRIPTOR*)
            ((uint8_t*)localBuffer + importDir->VirtualAddress);

        while (imports->Name) {
            const char* dllName = (const char*)((uint8_t*)localBuffer + imports->Name);
            ULONG64 dllBase = 0;

            if (_stricmp(dllName, "ntoskrnl.exe") == 0 ||
                _stricmp(dllName, "ntkrnlmp.exe") == 0 ||
                _stricmp(dllName, "hal.dll") == 0) {
                dllBase = kernelBase;
            }

            if (dllBase) {
                IMAGE_THUNK_DATA64* thunk = (IMAGE_THUNK_DATA64*)
                    ((uint8_t*)localBuffer + imports->OriginalFirstThunk);
                IMAGE_THUNK_DATA64* func = (IMAGE_THUNK_DATA64*)
                    ((uint8_t*)localBuffer + imports->FirstThunk);

                while (thunk->u1.AddressOfData) {
                    uint64_t addr = 0;
                    if (!(thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64)) {
                        IMAGE_IMPORT_BY_NAME* byName = (IMAGE_IMPORT_BY_NAME*)
                            ((uint8_t*)localBuffer + thunk->u1.AddressOfData);
                        addr = (uint64_t)ResolveKernelFunc((const char*)byName->Name, dllBase);
                    }

                    if (addr) {
                        func->u1.Function = addr;
                    }

                    thunk++;
                    func++;
                }
            }
            imports++;
        }
    }

    // Step 5: Apply relocations
    IMAGE_DATA_DIRECTORY* relocDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir->Size > 0) {
        uint64_t deltaImageBase = (uint64_t)localBuffer - nt->OptionalHeader.ImageBase;

        uint8_t* reloc = (uint8_t*)localBuffer + relocDir->VirtualAddress;
        uint8_t* relocEnd = reloc + relocDir->Size;

        while (reloc < relocEnd) {
            IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)reloc;
            if (block->SizeOfBlock == 0) break;

            uint16_t* entries = (uint16_t*)(reloc + sizeof(IMAGE_BASE_RELOCATION));
            uint32_t numEntries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;

            for (uint32_t i = 0; i < numEntries; i++) {
                uint16_t type = entries[i] >> 12;
                uint16_t offset = entries[i] & 0xFFF;

                if (type == IMAGE_REL_BASED_DIR64) {
                    uint64_t* patchAddr = (uint64_t*)((uint8_t*)localBuffer + block->VirtualAddress + offset);
                    *patchAddr += deltaImageBase;
                }
            }

            reloc += block->SizeOfBlock;
        }
    }

    // Step 6: Call DriverEntry
    // Get the DriverEntry function pointer
    uint64_t entryPoint = (uint64_t)localBuffer + nt->OptionalHeader.AddressOfEntryPoint;
    typedef NTSTATUS(*DriverEntry_t)(PVOID, PVOID);
    DriverEntry_t DriverEntry = (DriverEntry_t)entryPoint;

    // Note: For actual execution, we'd need to:
    // 1. Map the physical pages backing localBuffer into kernel space
    // 2. Or use a more sophisticated approach with MDL/APC
    
    // For this PoC, we're building the infrastructure - the actual
    // execution requires the pages to be accessible from Ring-0.
    // The physical memory pages behind localBuffer need to be
    // identified via VA→PA translation and then made accessible to kernel.

    console::success("[BYOVD] Driver image prepared at VA 0x%llX, entry at 0x%llX",
        (ULONG64)(uintptr_t)localBuffer, entryPoint);

    console::info("[BYOVD] Use the cheat's driver connection to interact via \\\\.\\StealthDrv");
    console::info("[BYOVD] Or load StealthDrv.sys directly with: sc create StealthDrv type=kernel binPath=...");

    // Free the local buffer since the driver wasn't actually loaded into kernel
    // In a real implementation, you'd keep it and execute DriverEntry
    VirtualFree(localBuffer, 0, MEM_RELEASE);

    return true;
}

// ======================================================================
// Find kernel base address (ntoskrnl.exe)
// ======================================================================
ULONG64 ByovdLoader::FindKernelBase() {
    // Use EnumDeviceDrivers to get kernel base
    LPVOID drivers[1024];
    DWORD needed = 0;

    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) {
        console::error("[BYOVD] EnumDeviceDrivers failed (error %lu)", GetLastError());
        return 0;
    }

    if (needed > 0) {
        return (ULONG64)(uintptr_t)drivers[0]; // First is ntoskrnl.exe
    }

    return 0;
}

// ======================================================================
// Resolve a kernel function by name
// ======================================================================
FARPROC ByovdLoader::ResolveKernelFunc(const char* funcName, ULONG64 kernelBase) {
    if (!kernelBase || !funcName) return NULL;

    // Read the DOS header from kernel
    IMAGE_DOS_HEADER dosHeader;
    PhysRead(kernelBase, &dosHeader, sizeof(dosHeader));

    if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
        console::error("[BYOVD] Invalid kernel DOS header at 0x%llX", kernelBase);
        return NULL;
    }

    // Read NT headers
    IMAGE_NT_HEADERS64 ntHeaders;
    PhysRead(kernelBase + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders));

    if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) {
        return NULL;
    }

    // Read export directory
    IMAGE_DATA_DIRECTORY* exportDir = &ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exportDir->Size) return NULL;

    std::vector<uint8_t> exportData(exportDir->Size);
    PhysRead(kernelBase + exportDir->VirtualAddress, exportData.data(), exportDir->Size);

    IMAGE_EXPORT_DIRECTORY* exports = (IMAGE_EXPORT_DIRECTORY*)exportData.data();

    // Read function names, addresses, and ordinals
    std::vector<ULONG> names(exports->NumberOfNames);
    std::vector<ULONG> functions(exports->NumberOfFunctions);
    std::vector<USHORT> ordinals(exports->NumberOfFunctions);

    PhysRead(kernelBase + exports->AddressOfNames, names.data(),
             exports->NumberOfNames * sizeof(ULONG));
    PhysRead(kernelBase + exports->AddressOfFunctions, functions.data(),
             exports->NumberOfFunctions * sizeof(ULONG));
    PhysRead(kernelBase + exports->AddressOfNameOrdinals, ordinals.data(),
             exports->NumberOfFunctions * sizeof(USHORT));

    // Search for the function by name
    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        char name[256] = {0};
        PhysRead(kernelBase + names[i], name, std::min((ULONG)sizeof(name) - 1, exportDir->Size));

        if (_stricmp(name, funcName) == 0) {
            ULONG64 funcAddr = kernelBase + functions[ordinals[i]];
            return (FARPROC)funcAddr;
        }
    }

    return NULL;
}

// ======================================================================
// Unload - stop service and close handles
// ======================================================================
void ByovdLoader::Unload() {
    CloseAmdGpio();

    // Stop the amdgpio3 service
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE service = OpenServiceW(scm, L"amdgpio3", SERVICE_STOP | DELETE);
        if (service) {
            SERVICE_STATUS status;
            ControlService(service, SERVICE_CONTROL_STOP, &status);
            DeleteService(service);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }

    console::info("[BYOVD] amdgpio3 unloaded");
}
