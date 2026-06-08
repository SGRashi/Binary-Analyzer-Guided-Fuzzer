#include "binary.hpp"  // Phase 1
#include "disasm.hpp"  // Phase 2
#include <iostream>
#include <memory>
#include <LIEF/ELF.hpp>

int main(int argc, char** argv) {
    
    if(argc != 2){
        std::cout << "Usage: " << argv[0] << " <path-to-binary>" << "\n";
        return 1;
    }

    std::string path = argv[1];

    std::unique_ptr<LIEF::ELF::Binary> elf = LIEF::ELF::Parser::parse(path);
    if(!elf) {
        std::cerr << "Error: Invalid ELF file or failed to parse: " << path << "\n";
        return 1;
    }

    //Phase 1
    analyze_binary(path);
    //Phase 2 
    disassemble_binary(elf.get());

    return 0;
}