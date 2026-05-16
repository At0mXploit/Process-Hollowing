#include <windows.h>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                     LPSTR lpCmdLine, int nCmdShow) {
      MessageBoxA(NULL, "I am inside Notepad!", "Hollowed!", MB_OK);
      return 0;
}
