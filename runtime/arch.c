// Per-architecture glue: the trusted syscall stub and the jump into the guest.
#include "rt.h"

#if defined(__aarch64__)
__asm__(".text\n"
        ".globl rt_syscall\n.type rt_syscall,%function\nrt_syscall:\n"
        " mov x8, x0\n mov x0, x1\n mov x1, x2\n mov x2, x3\n"
        " mov x3, x4\n mov x4, x5\n mov x5, x6\n"
        ".globl rt_stub_start\nrt_stub_start:\n svc #0\n"
        ".globl rt_stub_end\nrt_stub_end:\n ret\n"
        ".size rt_syscall, .-rt_syscall\n"

        // rt_enter(sp, entry): x0 = new sp, x1 = entry.
        ".globl rt_enter\n.type rt_enter,%function\nrt_enter:\n"
        " mov sp, x0\n mov x16, x1\n"
        " mov x0, xzr\n mov x1, xzr\n mov x2, xzr\n mov x3, xzr\n"
        " mov x4, xzr\n mov x5, xzr\n mov x6, xzr\n mov x7, xzr\n"
        " mov x8, xzr\n mov x9, xzr\n mov x10, xzr\n mov x11, xzr\n"
        " mov x12, xzr\n mov x13, xzr\n mov x14, xzr\n mov x15, xzr\n"
        " mov x17, xzr\n mov x18, xzr\n mov x19, xzr\n mov x20, xzr\n"
        " mov x21, xzr\n mov x22, xzr\n mov x23, xzr\n mov x24, xzr\n"
        " mov x25, xzr\n mov x26, xzr\n mov x27, xzr\n mov x28, xzr\n"
        " mov x29, xzr\n mov x30, xzr\n"
        " br x16\n"
        ".size rt_enter, .-rt_enter\n"

        // rt_call_on_stack(fn, arg, stack_top)
        ".globl rt_call_on_stack\n.type rt_call_on_stack,%function\nrt_call_on_stack:\n"
        " mov sp, x2\n mov x16, x0\n mov x0, x1\n mov x29, xzr\n mov x30, xzr\n"
        " blr x16\n brk #0\n"
        ".size rt_call_on_stack, .-rt_call_on_stack\n");
#elif defined(__x86_64__)
__asm__(".text\n"
        ".globl rt_syscall\n.type rt_syscall,@function\nrt_syscall:\n"
        " mov %rdi,%rax\n mov %rsi,%rdi\n mov %rdx,%rsi\n mov %rcx,%rdx\n"
        " mov %r8,%r10\n mov %r9,%r8\n mov 8(%rsp),%r9\n"
        ".globl rt_stub_start\nrt_stub_start:\n syscall\n"
        ".globl rt_stub_end\nrt_stub_end:\n ret\n"
        ".size rt_syscall, .-rt_syscall\n"

        // rt_enter(sp, entry): rdi = new sp, rsi = entry.
        ".globl rt_enter\n.type rt_enter,@function\nrt_enter:\n"
        " mov %rdi,%rsp\n mov %rsi,%r11\n cld\n"
        " xor %eax,%eax\n xor %ebx,%ebx\n xor %ecx,%ecx\n xor %edx,%edx\n"
        " xor %esi,%esi\n xor %edi,%edi\n xor %ebp,%ebp\n"
        " xor %r8d,%r8d\n xor %r9d,%r9d\n xor %r10d,%r10d\n"
        " xor %r12d,%r12d\n xor %r13d,%r13d\n xor %r14d,%r14d\n xor %r15d,%r15d\n"
        " jmp *%r11\n"
        ".size rt_enter, .-rt_enter\n"

        // rt_call_on_stack(fn, arg, stack_top)
        ".globl rt_call_on_stack\n.type rt_call_on_stack,@function\nrt_call_on_stack:\n"
        " mov %rdx,%rsp\n mov %rdi,%rax\n mov %rsi,%rdi\n xor %ebp,%ebp\n"
        " call *%rax\n ud2\n"
        ".size rt_call_on_stack, .-rt_call_on_stack\n");
#else
#error "MultiOS runtime supports arm64 and x86_64 only"
#endif
