#ifndef AOS_HYPERVISOR_HV_VMX_H
#define AOS_HYPERVISOR_HV_VMX_H

#include <Hypervisor/hv.h>

typedef enum {
  HV_VMX_CAP_PINBASED = 0,
  HV_VMX_CAP_PROCBASED = 1,
  HV_VMX_CAP_PROCBASED2 = 2,
  HV_VMX_CAP_ENTRY = 3,
} hv_vmx_capability_t;

enum {
  CPU_BASED_TSC_OFFSET = 1u << 3,
  CPU_BASED2_RDTSCP = 1u << 3,
  CPU_BASED2_INVPCID = 1u << 12,
  CPU_BASED2_XSAVES_XRSTORS = 1u << 20,
  VMX_REASON_VMCALL = 18,
};

hv_return_t hv_vmx_read_capability(hv_vmx_capability_t capability, uint64_t *value);
hv_return_t hv_vmx_vcpu_read_vmcs(hv_vcpuid_t vcpu, uint32_t field, uint64_t *value);
hv_return_t hv_vmx_vcpu_write_vmcs(hv_vcpuid_t vcpu, uint32_t field, uint64_t value);

#endif
