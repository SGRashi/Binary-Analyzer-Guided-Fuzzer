#pragma once
#include <LIEF/ELF.hpp>
#include <capstone/capstone.h>
#include <iostream>
#include <vector>
#include <iomanip>
#include <sstream>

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

    //Initialising Capstone Engine
    csh handle;
    if(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        std::cerr << RED << "Error: Failed to initialize Capstone engine" << RESET << "\n";
        return;
    }

    //Setting Disassembly syntax to Intel
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);

    cs_insn* insn;
    size_t count = cs_disasm(handle, code.data(), code.size(), section_addr, 0, &insn);

    if(count > 0)
    {
        std::cout << std::left << std::setw(16) << "Address" << std::setw(25) << "Bytes (Hex)" << "Instruction" << "\n";
        std::cout << std::string(60, '-') << "\n";

        for(size_t i = 0; i<count; i++)
        {
            //Virtual memory address
            std::cout << "0x" << std::setw(14) << std::hex << insn[i].address;

            //Formatting and printing the raw machine code bytes
            std::string byte_str = "";
            for(size_t j=0; j<insn[i].size; j++) {
                std::stringstream ss;
                ss << std::setw(2) << std::setfill('0') << std::hex << (int)insn[i].bytes[j] << " ";
                byte_str += ss.str();
            }
            std::cout << std::setw(25) << std::left << byte_str;

            //Printing the actual assembly instructin mnemonic and operation
            std::cout << insn[i].mnemonic << " " << insn[i].op_str << "\n";
        }

        //Free memory allocated by Capstone
        cs_free(insn, count);
    }
    else{
        std::cerr << RED << "Error: Failed to disassemble given binary code bytes" << RESET << "\n";
    }

    //Closing Capstone handle
    cs_close(&handle);
}