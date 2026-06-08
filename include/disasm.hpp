#pragma once
#include <LIEF/ELF.hpp>
#include <capstone/capstone.h>
#include <iostream>
#include <vector>
#include <iomanip>

#define RESET "\033[0m"
#define BOLD  "\033[1m"
#define RED "\033[31m"

void disassemble_binary(LIEF::ELF::Binary* elf) {
    std::cout << BOLD << "Disassembling The Binary -->" << RESET << "\n";

    //Finding the .text section that contains executable code
    if(!elf->has_section(".text")) {
        std::cerr << "No .text section found. " << RED << "CANNOT DISASSEMBLE" << RESET << "\n";
        return;
    }

    const LIEF::ELF::Section* text_sec = elf->get_section(".text");
    if(!text_sec) {
        std::cerr << RED << "Error: Could not retrieve .text section reference" << RESET << "\n";
        return;
    }

    auto code = text_sec->content();
    uint64_t section_addr = text_sec->virtual_address();

    csh handle;
    if(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        std::cerr
    }
}