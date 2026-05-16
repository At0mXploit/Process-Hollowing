// Header.h

#pragma once
#include <windows.h>

// NtUnmapViewOfSection is an undocumented NT API.
// Not in standard headers, so we define it and resolve at runtime via ntdll.
typedef NTSTATUS(WINAPI* _NtUnmapViewOfSectionFunc)(HANDLE ProcessHandle, PVOID BaseAddress);

// Represents a relocation block in the .reloc section.
// Each block corresponds to one 4KB memory page.
typedef struct RELOCATION_BLOCK {
    DWORD PageAddress;  // RVA of the page
    DWORD BlockSize;    // Size of this block including entries
} RELOCATION_BLOCK, *PRELOCATION_BLOCK;

// Represents a single relocation entry inside a page.
// Uses bitfields: 12-bit offset within page, 4-bit relocation type.
typedef struct RELOCATION_ENTRY {
    USHORT Offset : 12;  // Offset inside 4KB page
    USHORT Type   : 4;   // Relocation type
} RELOCATION_ENTRY, *PRELOCATION_ENTRY;
