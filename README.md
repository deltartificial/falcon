# falcon

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig: Falcon-512 and Falcon-1024.

Goals: keys and signatures byte-identical to FIPS 206, signing well under a millisecond for
Falcon-512, std only, no allocator in the library.

Status: work in progress.
