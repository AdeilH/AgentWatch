#include <iostream>

#if defined(_WIN32)
#error "Windows is not supported"
#endif

#ifndef AW_VERSION
#define AW_VERSION "dev"
#endif

int main() {
    std::cout << "aw " << AW_VERSION << "\n";
    return 0;
}
