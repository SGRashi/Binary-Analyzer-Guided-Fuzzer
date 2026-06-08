#include "binary.hpp"
#include <iostream>

int main(int argc, char** argv) {
   
    if (argc != 2) {
        std::cout << "Usage: " << argv[0] << " <path_to_binary>\n";
        return 1;
    }

    analyze_binary(argv[1]);
    
    return 0;
}