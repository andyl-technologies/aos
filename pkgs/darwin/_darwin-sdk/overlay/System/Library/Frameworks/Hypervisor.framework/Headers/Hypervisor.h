#ifndef AOS_HYPERVISOR_H
#define AOS_HYPERVISOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <os/object.h>

#if defined(__aarch64__) || defined(__arm64__)

typedef int32_t hv_return_t;
#define HV_SUCCESS ((hv_return_t)0)
#define HV_ERROR ((hv_return_t)0xfae94001u)
#define HV_BUSY ((hv_return_t)0xfae94002u)
#define HV_BAD_ARGUMENT ((hv_return_t)0xfae94003u)
#define HV_ILLEGAL_GUEST_STATE ((hv_return_t)0xfae94004u)
#define HV_NO_RESOURCES ((hv_return_t)0xfae94005u)
#define HV_NO_DEVICE ((hv_return_t)0xfae94006u)
#define HV_DENIED ((hv_return_t)0xfae94007u)
#define HV_UNSUPPORTED ((hv_return_t)0xfae9400fu)

typedef uint64_t hv_memory_flags_t;
enum {
  HV_MEMORY_READ = 1ull << 0,
  HV_MEMORY_WRITE = 1ull << 1,
  HV_MEMORY_EXEC = 1ull << 2,
};

typedef struct hv_vm_config_s *hv_vm_config_t;
typedef struct hv_vcpu_config_s *hv_vcpu_config_t;
typedef uint64_t hv_ipa_t;
typedef uint64_t hv_vcpu_t;
typedef uint32_t hv_exit_reason_t;
enum {
  HV_EXIT_REASON_CANCELED,
  HV_EXIT_REASON_EXCEPTION,
  HV_EXIT_REASON_VTIMER_ACTIVATED,
  HV_EXIT_REASON_UNKNOWN,
};

typedef struct {
  uint64_t syndrome;
  uint64_t virtual_address;
  hv_ipa_t physical_address;
} hv_vcpu_exit_exception_t;

typedef struct {
  hv_exit_reason_t reason;
  hv_vcpu_exit_exception_t exception;
} hv_vcpu_exit_t;

typedef __attribute__((ext_vector_type(16))) uint8_t hv_simd_fp_uchar16_t;

typedef uint32_t hv_reg_t;
enum {
  HV_REG_X0,
  HV_REG_X1,
  HV_REG_X2,
  HV_REG_X3,
  HV_REG_X4,
  HV_REG_X5,
  HV_REG_X6,
  HV_REG_X7,
  HV_REG_X8,
  HV_REG_X9,
  HV_REG_X10,
  HV_REG_X11,
  HV_REG_X12,
  HV_REG_X13,
  HV_REG_X14,
  HV_REG_X15,
  HV_REG_X16,
  HV_REG_X17,
  HV_REG_X18,
  HV_REG_X19,
  HV_REG_X20,
  HV_REG_X21,
  HV_REG_X22,
  HV_REG_X23,
  HV_REG_X24,
  HV_REG_X25,
  HV_REG_X26,
  HV_REG_X27,
  HV_REG_X28,
  HV_REG_X29,
  HV_REG_X30,
  HV_REG_PC,
  HV_REG_FPCR,
  HV_REG_FPSR,
  HV_REG_CPSR,
};

typedef uint32_t hv_simd_fp_reg_t;
enum {
  HV_SIMD_FP_REG_Q0,
  HV_SIMD_FP_REG_Q1,
  HV_SIMD_FP_REG_Q2,
  HV_SIMD_FP_REG_Q3,
  HV_SIMD_FP_REG_Q4,
  HV_SIMD_FP_REG_Q5,
  HV_SIMD_FP_REG_Q6,
  HV_SIMD_FP_REG_Q7,
  HV_SIMD_FP_REG_Q8,
  HV_SIMD_FP_REG_Q9,
  HV_SIMD_FP_REG_Q10,
  HV_SIMD_FP_REG_Q11,
  HV_SIMD_FP_REG_Q12,
  HV_SIMD_FP_REG_Q13,
  HV_SIMD_FP_REG_Q14,
  HV_SIMD_FP_REG_Q15,
  HV_SIMD_FP_REG_Q16,
  HV_SIMD_FP_REG_Q17,
  HV_SIMD_FP_REG_Q18,
  HV_SIMD_FP_REG_Q19,
  HV_SIMD_FP_REG_Q20,
  HV_SIMD_FP_REG_Q21,
  HV_SIMD_FP_REG_Q22,
  HV_SIMD_FP_REG_Q23,
  HV_SIMD_FP_REG_Q24,
  HV_SIMD_FP_REG_Q25,
  HV_SIMD_FP_REG_Q26,
  HV_SIMD_FP_REG_Q27,
  HV_SIMD_FP_REG_Q28,
  HV_SIMD_FP_REG_Q29,
  HV_SIMD_FP_REG_Q30,
  HV_SIMD_FP_REG_Q31,
};

typedef uint16_t hv_sys_reg_t;
enum {
  HV_SYS_REG_DBGBVR0_EL1 = 0x8004,
  HV_SYS_REG_DBGBCR0_EL1 = 0x8005,
  HV_SYS_REG_DBGWVR0_EL1 = 0x8006,
  HV_SYS_REG_DBGWCR0_EL1 = 0x8007,
  HV_SYS_REG_DBGBVR1_EL1 = 0x800c,
  HV_SYS_REG_DBGBCR1_EL1 = 0x800d,
  HV_SYS_REG_DBGWVR1_EL1 = 0x800e,
  HV_SYS_REG_DBGWCR1_EL1 = 0x800f,
  HV_SYS_REG_MDCCINT_EL1 = 0x8010,
  HV_SYS_REG_MDSCR_EL1 = 0x8012,
  HV_SYS_REG_DBGBVR2_EL1 = 0x8014,
  HV_SYS_REG_DBGBCR2_EL1 = 0x8015,
  HV_SYS_REG_DBGWVR2_EL1 = 0x8016,
  HV_SYS_REG_DBGWCR2_EL1 = 0x8017,
  HV_SYS_REG_DBGBVR3_EL1 = 0x801c,
  HV_SYS_REG_DBGBCR3_EL1 = 0x801d,
  HV_SYS_REG_DBGWVR3_EL1 = 0x801e,
  HV_SYS_REG_DBGWCR3_EL1 = 0x801f,
  HV_SYS_REG_DBGBVR4_EL1 = 0x8024,
  HV_SYS_REG_DBGBCR4_EL1 = 0x8025,
  HV_SYS_REG_DBGWVR4_EL1 = 0x8026,
  HV_SYS_REG_DBGWCR4_EL1 = 0x8027,
  HV_SYS_REG_DBGBVR5_EL1 = 0x802c,
  HV_SYS_REG_DBGBCR5_EL1 = 0x802d,
  HV_SYS_REG_DBGWVR5_EL1 = 0x802e,
  HV_SYS_REG_DBGWCR5_EL1 = 0x802f,
  HV_SYS_REG_DBGBVR6_EL1 = 0x8034,
  HV_SYS_REG_DBGBCR6_EL1 = 0x8035,
  HV_SYS_REG_DBGWVR6_EL1 = 0x8036,
  HV_SYS_REG_DBGWCR6_EL1 = 0x8037,
  HV_SYS_REG_DBGBVR7_EL1 = 0x803c,
  HV_SYS_REG_DBGBCR7_EL1 = 0x803d,
  HV_SYS_REG_DBGWVR7_EL1 = 0x803e,
  HV_SYS_REG_DBGWCR7_EL1 = 0x803f,
  HV_SYS_REG_DBGBVR8_EL1 = 0x8044,
  HV_SYS_REG_DBGBCR8_EL1 = 0x8045,
  HV_SYS_REG_DBGWVR8_EL1 = 0x8046,
  HV_SYS_REG_DBGWCR8_EL1 = 0x8047,
  HV_SYS_REG_DBGBVR9_EL1 = 0x804c,
  HV_SYS_REG_DBGBCR9_EL1 = 0x804d,
  HV_SYS_REG_DBGWVR9_EL1 = 0x804e,
  HV_SYS_REG_DBGWCR9_EL1 = 0x804f,
  HV_SYS_REG_DBGBVR10_EL1 = 0x8054,
  HV_SYS_REG_DBGBCR10_EL1 = 0x8055,
  HV_SYS_REG_DBGWVR10_EL1 = 0x8056,
  HV_SYS_REG_DBGWCR10_EL1 = 0x8057,
  HV_SYS_REG_DBGBVR11_EL1 = 0x805c,
  HV_SYS_REG_DBGBCR11_EL1 = 0x805d,
  HV_SYS_REG_DBGWVR11_EL1 = 0x805e,
  HV_SYS_REG_DBGWCR11_EL1 = 0x805f,
  HV_SYS_REG_DBGBVR12_EL1 = 0x8064,
  HV_SYS_REG_DBGBCR12_EL1 = 0x8065,
  HV_SYS_REG_DBGWVR12_EL1 = 0x8066,
  HV_SYS_REG_DBGWCR12_EL1 = 0x8067,
  HV_SYS_REG_DBGBVR13_EL1 = 0x806c,
  HV_SYS_REG_DBGBCR13_EL1 = 0x806d,
  HV_SYS_REG_DBGWVR13_EL1 = 0x806e,
  HV_SYS_REG_DBGWCR13_EL1 = 0x806f,
  HV_SYS_REG_DBGBVR14_EL1 = 0x8074,
  HV_SYS_REG_DBGBCR14_EL1 = 0x8075,
  HV_SYS_REG_DBGWVR14_EL1 = 0x8076,
  HV_SYS_REG_DBGWCR14_EL1 = 0x8077,
  HV_SYS_REG_DBGBVR15_EL1 = 0x807c,
  HV_SYS_REG_DBGBCR15_EL1 = 0x807d,
  HV_SYS_REG_DBGWVR15_EL1 = 0x807e,
  HV_SYS_REG_DBGWCR15_EL1 = 0x807f,
  HV_SYS_REG_MIDR_EL1 = 0xc000,
  HV_SYS_REG_MPIDR_EL1 = 0xc005,
  HV_SYS_REG_ID_AA64PFR0_EL1 = 0xc020,
  HV_SYS_REG_ID_AA64PFR1_EL1 = 0xc021,
  HV_SYS_REG_ID_AA64DFR0_EL1 = 0xc028,
  HV_SYS_REG_ID_AA64DFR1_EL1 = 0xc029,
  HV_SYS_REG_ID_AA64ISAR0_EL1 = 0xc030,
  HV_SYS_REG_ID_AA64ISAR1_EL1 = 0xc031,
  HV_SYS_REG_ID_AA64MMFR0_EL1 = 0xc038,
  HV_SYS_REG_ID_AA64MMFR1_EL1 = 0xc039,
  HV_SYS_REG_ID_AA64MMFR2_EL1 = 0xc03a,
  HV_SYS_REG_SCTLR_EL1 = 0xc080,
  HV_SYS_REG_CPACR_EL1 = 0xc082,
  HV_SYS_REG_TTBR0_EL1 = 0xc100,
  HV_SYS_REG_TTBR1_EL1 = 0xc101,
  HV_SYS_REG_TCR_EL1 = 0xc102,
  HV_SYS_REG_APIAKEYLO_EL1 = 0xc108,
  HV_SYS_REG_APIAKEYHI_EL1 = 0xc109,
  HV_SYS_REG_APIBKEYLO_EL1 = 0xc10a,
  HV_SYS_REG_APIBKEYHI_EL1 = 0xc10b,
  HV_SYS_REG_APDAKEYLO_EL1 = 0xc110,
  HV_SYS_REG_APDAKEYHI_EL1 = 0xc111,
  HV_SYS_REG_APDBKEYLO_EL1 = 0xc112,
  HV_SYS_REG_APDBKEYHI_EL1 = 0xc113,
  HV_SYS_REG_APGAKEYLO_EL1 = 0xc118,
  HV_SYS_REG_APGAKEYHI_EL1 = 0xc119,
  HV_SYS_REG_SPSR_EL1 = 0xc200,
  HV_SYS_REG_ELR_EL1 = 0xc201,
  HV_SYS_REG_SP_EL0 = 0xc208,
  HV_SYS_REG_AFSR0_EL1 = 0xc288,
  HV_SYS_REG_AFSR1_EL1 = 0xc289,
  HV_SYS_REG_ESR_EL1 = 0xc290,
  HV_SYS_REG_FAR_EL1 = 0xc300,
  HV_SYS_REG_PAR_EL1 = 0xc3a0,
  HV_SYS_REG_MAIR_EL1 = 0xc510,
  HV_SYS_REG_AMAIR_EL1 = 0xc518,
  HV_SYS_REG_VBAR_EL1 = 0xc600,
  HV_SYS_REG_CONTEXTIDR_EL1 = 0xc681,
  HV_SYS_REG_TPIDR_EL1 = 0xc684,
  HV_SYS_REG_CNTKCTL_EL1 = 0xc708,
  HV_SYS_REG_CSSELR_EL1 = 0xd000,
  HV_SYS_REG_TPIDR_EL0 = 0xde82,
  HV_SYS_REG_TPIDRRO_EL0 = 0xde83,
  HV_SYS_REG_CNTP_TVAL_EL0 = 0xdf10,
  HV_SYS_REG_CNTP_CTL_EL0 = 0xdf11,
  HV_SYS_REG_CNTP_CVAL_EL0 = 0xdf12,
  HV_SYS_REG_CNTV_CTL_EL0 = 0xdf19,
  HV_SYS_REG_CNTV_CVAL_EL0 = 0xdf1a,
  HV_SYS_REG_VPIDR_EL2 = 0xe000,
  HV_SYS_REG_VMPIDR_EL2 = 0xe005,
  HV_SYS_REG_SCTLR_EL2 = 0xe080,
  HV_SYS_REG_HCR_EL2 = 0xe088,
  HV_SYS_REG_MDCR_EL2 = 0xe089,
  HV_SYS_REG_CPTR_EL2 = 0xe08a,
  HV_SYS_REG_TTBR0_EL2 = 0xe100,
  HV_SYS_REG_TTBR1_EL2 = 0xe101,
  HV_SYS_REG_TCR_EL2 = 0xe102,
  HV_SYS_REG_VTTBR_EL2 = 0xe108,
  HV_SYS_REG_VTCR_EL2 = 0xe10a,
  HV_SYS_REG_SPSR_EL2 = 0xe200,
  HV_SYS_REG_ELR_EL2 = 0xe201,
  HV_SYS_REG_SP_EL1 = 0xe208,
  HV_SYS_REG_ESR_EL2 = 0xe290,
  HV_SYS_REG_FAR_EL2 = 0xe300,
  HV_SYS_REG_HPFAR_EL2 = 0xe304,
  HV_SYS_REG_MAIR_EL2 = 0xe510,
  HV_SYS_REG_VBAR_EL2 = 0xe600,
  HV_SYS_REG_TPIDR_EL2 = 0xe682,
  HV_SYS_REG_CNTVOFF_EL2 = 0xe703,
  HV_SYS_REG_CNTHCTL_EL2 = 0xe708,
  HV_SYS_REG_CNTHP_TVAL_EL2 = 0xe710,
  HV_SYS_REG_CNTHP_CTL_EL2 = 0xe711,
  HV_SYS_REG_CNTHP_CVAL_EL2 = 0xe712,
  HV_SYS_REG_SP_EL2 = 0xf208,
};

typedef uint32_t hv_interrupt_type_t;
enum {
  HV_INTERRUPT_TYPE_IRQ,
  HV_INTERRUPT_TYPE_FIQ,
};

typedef uint32_t hv_feature_reg_t;
enum {
  HV_FEATURE_REG_ID_AA64DFR0_EL1,
  HV_FEATURE_REG_ID_AA64DFR1_EL1,
  HV_FEATURE_REG_ID_AA64ISAR0_EL1,
  HV_FEATURE_REG_ID_AA64ISAR1_EL1,
  HV_FEATURE_REG_ID_AA64MMFR0_EL1,
  HV_FEATURE_REG_ID_AA64MMFR1_EL1,
  HV_FEATURE_REG_ID_AA64MMFR2_EL1,
  HV_FEATURE_REG_ID_AA64PFR0_EL1,
  HV_FEATURE_REG_ID_AA64PFR1_EL1,
};

hv_vm_config_t hv_vm_config_create(void);
hv_return_t hv_vm_config_get_default_ipa_size(uint32_t *ipa_bit_length);
hv_return_t hv_vm_config_get_max_ipa_size(uint32_t *ipa_bit_length);
hv_return_t hv_vm_config_set_ipa_size(hv_vm_config_t config, uint32_t ipa_bit_length);
hv_return_t hv_vm_config_get_el2_supported(bool *el2_supported);
hv_return_t hv_vm_config_set_el2_enabled(hv_vm_config_t config, bool el2_enabled);
hv_return_t hv_vm_create(hv_vm_config_t config);
hv_return_t hv_vm_destroy(void);
hv_return_t hv_vm_map(void *address, hv_ipa_t ipa, size_t size, hv_memory_flags_t flags);
hv_return_t hv_vm_unmap(hv_ipa_t ipa, size_t size);
hv_return_t hv_vm_protect(hv_ipa_t ipa, size_t size, hv_memory_flags_t flags);

hv_vcpu_config_t hv_vcpu_config_create(void);
hv_return_t hv_vcpu_config_get_feature_reg(hv_vcpu_config_t config, hv_feature_reg_t reg, uint64_t *value);
hv_return_t hv_vcpu_create(hv_vcpu_t *vcpu, hv_vcpu_exit_t **exit, hv_vcpu_config_t config);
hv_return_t hv_vcpu_destroy(hv_vcpu_t vcpu);
hv_return_t hv_vcpu_get_reg(hv_vcpu_t vcpu, hv_reg_t reg, uint64_t *value);
hv_return_t hv_vcpu_set_reg(hv_vcpu_t vcpu, hv_reg_t reg, uint64_t value);
hv_return_t hv_vcpu_get_simd_fp_reg(hv_vcpu_t vcpu, hv_simd_fp_reg_t reg, hv_simd_fp_uchar16_t *value);
hv_return_t hv_vcpu_set_simd_fp_reg(hv_vcpu_t vcpu, hv_simd_fp_reg_t reg, hv_simd_fp_uchar16_t value);
hv_return_t hv_vcpu_get_sys_reg(hv_vcpu_t vcpu, hv_sys_reg_t reg, uint64_t *value);
hv_return_t hv_vcpu_set_sys_reg(hv_vcpu_t vcpu, hv_sys_reg_t reg, uint64_t value);
hv_return_t hv_vcpu_set_pending_interrupt(hv_vcpu_t vcpu, hv_interrupt_type_t type, bool pending);
hv_return_t hv_vcpu_set_trap_debug_exceptions(hv_vcpu_t vcpu, bool enabled);
hv_return_t hv_vcpu_set_trap_debug_reg_accesses(hv_vcpu_t vcpu, bool enabled);
hv_return_t hv_vcpu_run(hv_vcpu_t vcpu);
hv_return_t hv_vcpus_exit(hv_vcpu_t *vcpus, uint32_t count);
hv_return_t hv_vcpu_get_exec_time(hv_vcpu_t vcpu, uint64_t *time);
hv_return_t hv_vcpu_set_vtimer_mask(hv_vcpu_t vcpu, bool masked);
hv_return_t hv_vcpu_set_vtimer_offset(hv_vcpu_t vcpu, uint64_t offset);

typedef struct hv_gic_config_s *hv_gic_config_t;
typedef struct hv_gic_state_s *hv_gic_state_t;

enum {
  HV_GIC_INT_MAINTENANCE = 25,
};

typedef uint32_t hv_gic_distributor_reg_t;
enum {
  HV_GIC_DISTRIBUTOR_REG_GICD_CTLR = 0x0000,
  HV_GIC_DISTRIBUTOR_REG_GICD_TYPER = 0x0004,
  HV_GIC_DISTRIBUTOR_REG_GICD_IGROUPR0 = 0x0080,
  HV_GIC_DISTRIBUTOR_REG_GICD_ISENABLER0 = 0x0100,
  HV_GIC_DISTRIBUTOR_REG_GICD_ICENABLER0 = 0x0180,
  HV_GIC_DISTRIBUTOR_REG_GICD_ISPENDR0 = 0x0200,
  HV_GIC_DISTRIBUTOR_REG_GICD_ICPENDR0 = 0x0280,
  HV_GIC_DISTRIBUTOR_REG_GICD_ISACTIVER0 = 0x0300,
  HV_GIC_DISTRIBUTOR_REG_GICD_ICACTIVER0 = 0x0380,
  HV_GIC_DISTRIBUTOR_REG_GICD_IPRIORITYR0 = 0x0400,
  HV_GIC_DISTRIBUTOR_REG_GICD_ICFGR0 = 0x0c00,
  HV_GIC_DISTRIBUTOR_REG_GICD_IROUTER32 = 0x6100,
};

typedef uint32_t hv_gic_redistributor_reg_t;
enum {
  HV_GIC_REDISTRIBUTOR_REG_GICR_IGROUPR0 = 0x10080,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ISENABLER0 = 0x10100,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ICENABLER0 = 0x10180,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ISPENDR0 = 0x10200,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ICPENDR0 = 0x10280,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ISACTIVER0 = 0x10300,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ICACTIVER0 = 0x10380,
  HV_GIC_REDISTRIBUTOR_REG_GICR_IPRIORITYR0 = 0x10400,
  HV_GIC_REDISTRIBUTOR_REG_GICR_ICFGR1 = 0x10c04,
};

typedef uint16_t hv_gic_icc_reg_t;
enum {
  HV_GIC_ICC_REG_PMR_EL1 = 0xc230,
  HV_GIC_ICC_REG_BPR0_EL1 = 0xc643,
  HV_GIC_ICC_REG_AP0R0_EL1 = 0xc644,
  HV_GIC_ICC_REG_AP1R0_EL1 = 0xc648,
  HV_GIC_ICC_REG_BPR1_EL1 = 0xc663,
  HV_GIC_ICC_REG_CTLR_EL1 = 0xc664,
  HV_GIC_ICC_REG_SRE_EL1 = 0xc665,
  HV_GIC_ICC_REG_IGRPEN0_EL1 = 0xc666,
  HV_GIC_ICC_REG_IGRPEN1_EL1 = 0xc667,
};

typedef uint16_t hv_gic_ich_reg_t;
enum {
  HV_GIC_ICH_REG_AP0R0_EL2 = 0xe640,
  HV_GIC_ICH_REG_AP1R0_EL2 = 0xe648,
  HV_GIC_ICH_REG_HCR_EL2 = 0xe658,
  HV_GIC_ICH_REG_VMCR_EL2 = 0xe65f,
  HV_GIC_ICH_REG_LR0_EL2 = 0xe660,
};

hv_gic_config_t hv_gic_config_create(void);
hv_return_t hv_gic_config_set_distributor_base(hv_gic_config_t config, hv_ipa_t distributor_base_address);
hv_return_t hv_gic_config_set_redistributor_base(hv_gic_config_t config, hv_ipa_t redistributor_base_address);
hv_return_t hv_gic_create(hv_gic_config_t gic_config);
hv_return_t hv_gic_set_spi(uint32_t intid, bool level);
hv_return_t hv_gic_get_distributor_reg(hv_gic_distributor_reg_t reg, uint64_t *value);
hv_return_t hv_gic_set_distributor_reg(hv_gic_distributor_reg_t reg, uint64_t value);
hv_return_t hv_gic_get_redistributor_reg(hv_vcpu_t vcpu, hv_gic_redistributor_reg_t reg, uint64_t *value);
hv_return_t hv_gic_set_redistributor_reg(hv_vcpu_t vcpu, hv_gic_redistributor_reg_t reg, uint64_t value);
hv_return_t hv_gic_get_icc_reg(hv_vcpu_t vcpu, hv_gic_icc_reg_t reg, uint64_t *value);
hv_return_t hv_gic_set_icc_reg(hv_vcpu_t vcpu, hv_gic_icc_reg_t reg, uint64_t value);
hv_return_t hv_gic_get_ich_reg(hv_vcpu_t vcpu, hv_gic_ich_reg_t reg, uint64_t *value);
hv_return_t hv_gic_set_ich_reg(hv_vcpu_t vcpu, hv_gic_ich_reg_t reg, uint64_t value);
hv_gic_state_t hv_gic_state_create(void);
hv_return_t hv_gic_state_get_size(hv_gic_state_t state, size_t *gic_state_size);
hv_return_t hv_gic_state_get_data(hv_gic_state_t state, void *gic_state_data);
hv_return_t hv_gic_set_state(const void *gic_state_data, size_t gic_state_size);

#else
#include <Hypervisor/hv.h>
#include <Hypervisor/hv_vmx.h>
#endif

#endif
