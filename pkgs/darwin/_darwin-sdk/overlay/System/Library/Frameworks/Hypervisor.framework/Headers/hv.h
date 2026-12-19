#ifndef AOS_HYPERVISOR_HV_H
#define AOS_HYPERVISOR_HV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef int32_t hv_return_t;
#define HV_SUCCESS ((hv_return_t)0)
#define HV_ERROR ((hv_return_t)0xfae94001u)
#define HV_BUSY ((hv_return_t)0xfae94002u)
#define HV_BAD_ARGUMENT ((hv_return_t)0xfae94003u)
#define HV_NO_RESOURCES ((hv_return_t)0xfae94005u)
#define HV_NO_DEVICE ((hv_return_t)0xfae94006u)
#define HV_DENIED ((hv_return_t)0xfae94007u)
#define HV_UNSUPPORTED ((hv_return_t)0xfae9400fu)

typedef uint64_t hv_memory_flags_t;
typedef uint64_t hv_vm_options_t;
typedef uint64_t hv_vcpu_options_t;
typedef unsigned int hv_vcpuid_t;
typedef const void *hv_uvaddr_t;
typedef uint64_t hv_gpaddr_t;
enum {
  HV_MEMORY_READ = 1ull << 0,
  HV_MEMORY_WRITE = 1ull << 1,
  HV_MEMORY_EXEC = 1ull << 2,
  HV_VM_DEFAULT = 0,
  HV_VCPU_DEFAULT = 0,
  HV_DEADLINE_FOREVER = ~0ull,
};

typedef enum {
  HV_X86_RIP,
  HV_X86_RFLAGS,
  HV_X86_RAX,
  HV_X86_RCX,
  HV_X86_RDX,
  HV_X86_RBX,
  HV_X86_RSI,
  HV_X86_RDI,
  HV_X86_RSP,
  HV_X86_RBP,
  HV_X86_R8,
  HV_X86_R9,
  HV_X86_R10,
  HV_X86_R11,
  HV_X86_R12,
  HV_X86_R13,
  HV_X86_R14,
  HV_X86_R15,
  HV_X86_CS,
  HV_X86_SS,
  HV_X86_DS,
  HV_X86_ES,
  HV_X86_FS,
  HV_X86_GS,
  HV_X86_IDT_BASE,
  HV_X86_IDT_LIMIT,
  HV_X86_GDT_BASE,
  HV_X86_GDT_LIMIT,
  HV_X86_LDTR,
  HV_X86_LDT_BASE,
  HV_X86_LDT_LIMIT,
  HV_X86_LDT_AR,
  HV_X86_TR,
  HV_X86_TSS_BASE,
  HV_X86_TSS_LIMIT,
  HV_X86_TSS_AR,
  HV_X86_CR0,
  HV_X86_CR1,
  HV_X86_CR2,
  HV_X86_CR3,
  HV_X86_CR4,
  HV_X86_DR0,
  HV_X86_DR1,
  HV_X86_DR2,
  HV_X86_DR3,
  HV_X86_DR4,
  HV_X86_DR5,
  HV_X86_DR6,
  HV_X86_DR7,
  HV_X86_TPR,
  HV_X86_XCR0,
} hv_x86_reg_t;

hv_return_t hv_vm_create(hv_vm_options_t flags);
hv_return_t hv_vm_destroy(void);
hv_return_t hv_vm_map(hv_uvaddr_t address, hv_gpaddr_t gpa, size_t size, hv_memory_flags_t flags);
hv_return_t hv_vm_unmap(hv_gpaddr_t gpa, size_t size);
hv_return_t hv_vm_protect(hv_gpaddr_t gpa, size_t size, hv_memory_flags_t flags);
hv_return_t hv_vcpu_create(hv_vcpuid_t *vcpu, hv_vcpu_options_t flags);
hv_return_t hv_vcpu_destroy(hv_vcpuid_t vcpu);
hv_return_t hv_vcpu_read_register(hv_vcpuid_t vcpu, hv_x86_reg_t reg, uint64_t *value);
hv_return_t hv_vcpu_write_register(hv_vcpuid_t vcpu, hv_x86_reg_t reg, uint64_t value);
hv_return_t hv_vcpu_read_fpstate(hv_vcpuid_t vcpu, void *buffer, size_t size);
hv_return_t hv_vcpu_write_fpstate(hv_vcpuid_t vcpu, void *buffer, size_t size);
hv_return_t hv_vcpu_enable_native_msr(hv_vcpuid_t vcpu, uint32_t msr, bool enabled);
hv_return_t hv_vcpu_read_msr(hv_vcpuid_t vcpu, uint32_t msr, uint64_t *value);
hv_return_t hv_vcpu_write_msr(hv_vcpuid_t vcpu, uint32_t msr, uint64_t value);
hv_return_t hv_vcpu_invalidate_tlb(hv_vcpuid_t vcpu);
hv_return_t hv_vcpu_run(hv_vcpuid_t vcpu);
hv_return_t hv_vcpu_run_until(hv_vcpuid_t vcpu, uint64_t deadline);
hv_return_t hv_vcpu_interrupt(hv_vcpuid_t *vcpus, unsigned int count);
hv_return_t hv_vcpu_get_exec_time(hv_vcpuid_t vcpu, uint64_t *time);

#endif
