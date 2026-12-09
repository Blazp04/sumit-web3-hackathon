fn main() {
    // Builds the SP1 guest (../program) with the succinct toolchain and exposes its ELF path to
    // `include_elf!`.
    sp1_build::build_program_with_args("../program", Default::default());
}
