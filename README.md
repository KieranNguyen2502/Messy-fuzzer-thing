Really messy right now. Got a fuzzer up that uses Riescue to generate tests and ProcessorFuzz (it allows for Hypervisor and VM). CVA6 and SPIKE also in repo for bug-hunting. 

Idea is to use rememberr errata to find triggers-pairs, focusing on those pairs for fuzzing. I think generally fuzzing has only singled out component and I think if we target combos
then more bugs can be uncovered.

Don't know if any of these will work. Haven't run the fuzzer officially to find new bugs yet.
