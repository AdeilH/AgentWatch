#include <iostream>

#include "version.h"


#if defined(_WIN32)
#error "Windows is not supported"
#endif


int main() {
    std::cout << "aw " << AW_VERSION << "\n";
    return 0;
}
