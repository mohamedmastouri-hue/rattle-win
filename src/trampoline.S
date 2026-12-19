/* System V AMD64 guest entry & clone trampolines called from Microsoft x64 ABI host code.
 *
 * rw_enter_guest(uint64_t entry_rip, uint64_t guest_rsp, uint64_t *saved_host_rsp)
 *   rcx = entry_rip
 *   rdx = guest_rsp (16-byte aligned, pointing to [argc] per Linux x86-64 ABI)
 *   r8  = pointer to save host RSP (optional, may be NULL)
 */

    .text
    .globl rw_enter_guest
    .def rw_enter_guest; .scl 2; .type 32; .endef
rw_enter_guest:
    pushq %rbx
    pushq %rbp
    pushq %rdi
    pushq %rsi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    subq  $160, %rsp
    movdqu %xmm6,   0(%rsp)
    movdqu %xmm7,  16(%rsp)
    movdqu %xmm8,  32(%rsp)
    movdqu %xmm9,  48(%rsp)
    movdqu %xmm10, 64(%rsp)
    movdqu %xmm11, 80(%rsp)
    movdqu %xmm12, 96(%rsp)
    movdqu %xmm13, 112(%rsp)
    movdqu %xmm14, 128(%rsp)
    movdqu %xmm15, 144(%rsp)

    testq %r8, %r8
    jz    1f
    movq  %rsp, (%r8)
1:
    movq  %rcx, %rax
    movq  %rdx, %rsp

    xorq  %rbx, %rbx
    xorq  %rcx, %rcx
    xorq  %rdx, %rdx
    xorq  %rsi, %rsi
    xorq  %rdi, %rdi
    xorq  %rbp, %rbp
    xorq  %r8,  %r8
    xorq  %r9,  %r9
    xorq  %r10, %r10
    xorq  %r11, %r11
    xorq  %r12, %r12
    xorq  %r13, %r13
    xorq  %r14, %r14
    xorq  %r15, %r15

    jmpq  *%rax

/* rw_enter_clone_child(const RwCloneCtx *child, uint64_t *saved_host_rsp)
 *   rcx = pointer to RwCloneCtx:
 *     0x00: rbx, 0x08: rbp, 0x10: rdi, 0x18: rsi,
 *     0x20: r12, 0x28: r13, 0x30: r14, 0x38: r15,
 *     0x40: r8,  0x48: r9,  0x50: r10, 0x58: r11,
 *     0x60: rcx, 0x68: rdx, 0x70: rsp, 0x78: rip,
 *     0x80..0x17F: xmm0..xmm15 (16 * 16 bytes)
 *   rdx = pointer to save child thread host RSP
 */
    .globl rw_enter_clone_child
    .def rw_enter_clone_child; .scl 2; .type 32; .endef
rw_enter_clone_child:
    pushq %rbx
    pushq %rbp
    pushq %rdi
    pushq %rsi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    subq  $160, %rsp
    movdqu %xmm6,   0(%rsp)
    movdqu %xmm7,  16(%rsp)
    movdqu %xmm8,  32(%rsp)
    movdqu %xmm9,  48(%rsp)
    movdqu %xmm10, 64(%rsp)
    movdqu %xmm11, 80(%rsp)
    movdqu %xmm12, 96(%rsp)
    movdqu %xmm13, 112(%rsp)
    movdqu %xmm14, 128(%rsp)
    movdqu %xmm15, 144(%rsp)

    testq %rdx, %rdx
    jz    2f
    movq  %rsp, (%rdx)
2:
    movq  %rcx, %rax

    movdqu 0x080(%rax), %xmm0
    movdqu 0x090(%rax), %xmm1
    movdqu 0x0a0(%rax), %xmm2
    movdqu 0x0b0(%rax), %xmm3
    movdqu 0x0c0(%rax), %xmm4
    movdqu 0x0d0(%rax), %xmm5
    movdqu 0x0e0(%rax), %xmm6
    movdqu 0x0f0(%rax), %xmm7
    movdqu 0x100(%rax), %xmm8
    movdqu 0x110(%rax), %xmm9
    movdqu 0x120(%rax), %xmm10
    movdqu 0x130(%rax), %xmm11
    movdqu 0x140(%rax), %xmm12
    movdqu 0x150(%rax), %xmm13
    movdqu 0x160(%rax), %xmm14
    movdqu 0x170(%rax), %xmm15

    movq  0x00(%rax), %rbx
    movq  0x08(%rax), %rbp
    movq  0x10(%rax), %rdi
    movq  0x18(%rax), %rsi
    movq  0x20(%rax), %r12
    movq  0x28(%rax), %r13
    movq  0x30(%rax), %r14
    movq  0x38(%rax), %r15
    movq  0x40(%rax), %r8
    movq  0x48(%rax), %r9
    movq  0x50(%rax), %r10
    movq  0x58(%rax), %r11
    movq  0x60(%rax), %rcx
    movq  0x68(%rax), %rdx
    movq  0x70(%rax), %rsp
    /* Push target RIP onto child's stack? No, do NOT clobber child stack below RSP!
     * Use jmp *0x78(%rax) after loading rax? Wait: rax must be 0 in clone child.
     * Stage target RIP at -8(%rsp) only if unsafe? Better: restore via %rax?
     * Even cleaner: push RIP on host stack? No, rsp already switched.
     * Rattle/Linux clone returns 0 in rax and clobbers rcx/r11 per SYSCALL ABI.
     * Putting rip in %r11 and jumping *%r11 preserves rax==0 and never touches child stack! */
    movq  0x78(%rax), %r11
    xorq  %rax, %rax
    jmpq  *%r11

/* Restore host stack frame saved by rw_enter_guest or rw_enter_clone_child.
 * Signature:
 *   void rw_return_to_host(uint64_t saved_host_rsp, int exit_code) __attribute__((noreturn));
 */
    .globl rw_return_to_host
    .def rw_return_to_host; .scl 2; .type 32; .endef
rw_return_to_host:
    movq  %rcx, %rsp
    movl  %edx, %eax

    movdqu   0(%rsp), %xmm6
    movdqu  16(%rsp), %xmm7
    movdqu  32(%rsp), %xmm8
    movdqu  48(%rsp), %xmm9
    movdqu  64(%rsp), %xmm10
    movdqu  80(%rsp), %xmm11
    movdqu  96(%rsp), %xmm12
    movdqu 112(%rsp), %xmm13
    movdqu 128(%rsp), %xmm14
    movdqu 144(%rsp), %xmm15
    addq  $160, %rsp

    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %rsi
    popq  %rdi
    popq  %rbp
    popq  %rbx
    cld
    ret
