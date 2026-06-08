#include <LIEF/ELF.hpp>
#include <iostream>
#include <memory>
#include <string>

#define RESET "\033[0m"
#define BOLD  "\033[1m"

void analyze_binary(const std::string& path) {
    //Loading the binary
    std::unique_ptr<LIEF::ELF::Binary> elf = LIEF::ELF::Parser::parse(path);
    if(!elf){
        std::cerr << "Invalid ELF file: " << path << "\n";
        return;
    }

    //Checking PIE
    bool pie_enabled = elf->is_pie();

    //Checking NX(No-Execute)
    bool nx_enabled = true;
    bool has_gnu_stack = false;
    for(const LIEF::ELF::Segment& seg : elf->segments()) {
        if(seg.type() == LIEF::ELF::Segment::TYPE::GNU_STACK) {
            has_gnu_stack = true;
            nx_enabled = !seg.has(LIEF::ELF::Segment::FLAGS::X);
            break;
        }
    }

    //Checking Canary & Fortify
    bool canary_present = false;
    bool fortify_enabled = false;

    auto scan_symbols = [&](const auto& symbols) {
        for(const auto& sym : symbols) {
            if(sym.name() == "__stack_chk_fail") {
                canary_present = true;
            }

            if(sym.name().size() > 4 && sym.name().substr(sym.name().size() - 4) == "_chk") {
                fortify_enabled = true;
            }
        }
    };

    scan_symbols(elf->dynamic_symbols());
    scan_symbols(elf->symbols());

    //Checking RELRO
    std::string relro = "No RELRO";
    bool has_relro_seg = false;
    for (const auto& seg : elf->segments()) {
        if (seg.type() == LIEF::ELF::Segment::TYPE::GNU_RELRO) {
            has_relro_seg = true;
            break;
        }
    }

    if (has_relro_seg) {
        bool bind_now = false;
        using TAG = LIEF::ELF::DynamicEntry::TAG;
        
        
        if (elf->has(TAG::FLAGS_1)) {
            auto* flags1 = static_cast<LIEF::ELF::DynamicEntryFlags*>(elf->get(TAG::FLAGS_1));
            bind_now = flags1->has(LIEF::ELF::DynamicEntryFlags::FLAG::NOW);
        }
        
        if (!bind_now && elf->has(TAG::BIND_NOW)) {
            bind_now = true;
        }
        
        relro = bind_now ? "Full RELRO" : "Partial RELRO";
    }

    //Checking RWX segments
    bool has_rwx = false;
    for (const LIEF::ELF::Segment& seg : elf->segments()) {
        // If a segment has Read, Write, AND Execute flags all set at once
        if (seg.has(LIEF::ELF::Segment::FLAGS::R) && 
            seg.has(LIEF::ELF::Segment::FLAGS::W) && 
            seg.has(LIEF::ELF::Segment::FLAGS::X)) {
            has_rwx = true;
            break;
        }
    }

    //Checking Stripped
    bool stripped = !elf->has_section(".symtab");

    //output like checksec
    std::cout << BOLD <<"Analyzing --> '" << path << RESET << "'\n";
    std::cout << BOLD <<"    RELRO:     " << RESET << relro << "\n";
    std::cout << BOLD <<"    Stack:     " << RESET << (canary_present ? "Canary found" : "No canary found") << "\n";
    std::cout << BOLD <<"    NX:        " << RESET << (nx_enabled ? "NX enabled" : "NX disabled") << "\n";
    std::cout << BOLD <<"    GNU_STACK: " << RESET << (has_gnu_stack ? "Missing GNU Stack" : "GNU Stack present") << "\n";
    std::cout << BOLD <<"    PIE:       " << RESET << (pie_enabled ? "PIE enabled" : "No PIE") << "\n";
    std::cout << BOLD <<"    Fortify:   " << RESET << (fortify_enabled ? "Enabled" : "Disabled") << "\n";
    std::cout << BOLD <<"    RWX:       " << RESET << (has_rwx ? "Has RWX segments" : "No RWX segments") << "\n";
    std::cout << BOLD <<"    Stripped:  " << RESET << (stripped ? "Stripped" : "Not stripped") << "\n";
}