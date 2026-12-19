#include "memory/address_space.h"

#include "kernel/constants.hpp"
#include "kernel/target.h"

#include <cerrno>
#include <array>
#include <cctype>
#include <cstring>
#include <string_view>

/* Measured direct-map end. Defaults to the built-in bound and can only be
 * narrowed by a rooted /proc/iomem dump (apply_iomem_cache). KernelSnitch
 * reads it to bound its scan; it is never an authority wider than target.h. */
namespace ghostlock::kernel {
    uint64_t g_direct_map_end = DIRECT_MAP_END;
    direct_map_bank g_direct_map_banks[MAX_DIRECT_MAP_BANKS]{};
    std::size_t g_direct_map_bank_count = 0;
} // namespace ghostlock::kernel

namespace ghostlock::memory {
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

#include <limits>

    static bool starts_ci(std::string_view value, std::string_view prefix) {
        if (value.size() < prefix.size()) return false;
        for (std::size_t i = 0; i < prefix.size(); ++i) {
            const auto a = std::tolower(static_cast<unsigned char>(value[i]));
            const auto b = std::tolower(static_cast<unsigned char>(prefix[i]));
            if (a != b) return false;
        }
        return true;
    }

    SocFamily classify_soc_properties(std::string_view manufacturer,
                                      std::string_view model,
                                      std::string_view board_platform) {
        const std::string_view values[] = {manufacturer, model, board_platform};
        for (std::size_t i = 0; i < 3; ++i) {
            const std::string_view value = values[i];
            if (value.empty()) continue;
            if (starts_ci(value, "google") || starts_ci(value, "tensor") ||
                (i > 0 && (starts_ci(value, "gs") || starts_ci(value, "zuma")))) {
                return SocFamily::Google;
            }
        }
        for (std::size_t i = 0; i < 3; ++i) {
            const std::string_view value = values[i];
            if (value.empty()) continue;
            if (starts_ci(value, "mediatek") || starts_ci(value, "mtk") ||
                (i > 0 && starts_ci(value, "mt"))) {
                return SocFamily::Mtk;
            }
        }
        for (std::size_t i = 0; i < 3; ++i) {
            const std::string_view value = values[i];
            if (value.empty()) continue;
            if (starts_ci(value, "xring") || (i > 0 && starts_ci(value, "o1"))) {
                return SocFamily::Xring;
            }
        }
        for (std::size_t i = 0; i < 3; ++i) {
            const std::string_view value = values[i];
            if (value.empty()) continue;
            if (starts_ci(value, "qualcomm") || starts_ci(value, "qcom") ||
                starts_ci(value, "qti") || starts_ci(value, "snapdragon") ||
                (i > 0 && (starts_ci(value, "sm") || starts_ci(value, "sdm") ||
                           starts_ci(value, "msm") || starts_ci(value, "qcs")))) {
                return SocFamily::Qcom;
            }
        }
        return SocFamily::Unknown;
    }

    /* Android property lookup is unavailable in host fixed-vector tests; the
     * host build has no SoC properties, so it classifies as Unknown and the
     * tests exercise init_for_soc with an explicit family. */
#if defined(__ANDROID__)
    static SocFamily detect_target_soc(void) {
        const char *keys[] = {
            "ro.soc.manufacturer", "ro.soc.model", "ro.board.platform"
        };
        std::array<std::array<char, 256>, 3> values{};
        for (std::size_t i = 0; i < 3; ++i) {
            if (__system_property_get(keys[i], values[i].data()) <= 0) values[i][0] = '\0';
        }
        return classify_soc_properties(values[0].data(), values[1].data(), values[2].data());
    }
#else
    static SocFamily detect_target_soc(void) {
        return SocFamily::Unknown;
    }
#endif

    int32_t ResolvedAddresses::init_for_soc(const profile::TargetProfile *profile,
                                        SocFamily family) {
        const profile::kernel_offsets *values = profile->values();
        if (!values || !values->uname_r || !values->offsets.init_cred) {
            errno = EINVAL;
            return -1;
        }
        const auto &misc = values->misc;
        const bool has_load = misc.kernel_phys_load.has_value();
        const bool has_offset = misc.kernel_phys_offset.has_value();
        /* Only an explicitly detected Qualcomm has compiled physical defaults.
         * MediaTek's sampled fleet varies (0x40000000 / 0x40080000+0x40000000
         * / 0x80000000), and an unrecognised SoC has no witness at all; both
         * halves must come from the profile and a bypass fails closed here. */
        if (family != SocFamily::Qcom && (!has_load || !has_offset)) {
            errno = EINVAL;
            return -1;
        }
        *this = ResolvedAddresses{};
        soc = family;
        const auto image = target::KernelAddress<target::ImageAddressDomain>(kernel::KIMAGE_TEXT_BASE)
                .checked_add(values->offsets.init_cred);
        if (!image) {
            errno = ERANGE;
            return -1;
        }
        init_cred_image = *image;
        /* DRAM base for the image->direct-map translation: a profile override
         * wins; only Qualcomm may fall back to the compiled P0 default. */
        phys_offset = static_cast<uintptr_t>(
            has_offset ? *misc.kernel_phys_offset : kernel::P0_PHYS_OFFSET);
        if (has_load) {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                *misc.kernel_phys_load);
        } else if (soc == SocFamily::Qcom &&
                   std::string_view(values->uname_r).starts_with("6.12.")) {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::QC_GKI_6_12_PHYS_LOAD);
        } else {
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                kernel::P0_KERNEL_PHYS_LOAD);
        }
        return 0;
    }

    int32_t ResolvedAddresses::init(const profile::TargetProfile *profile) {
        return init_for_soc(profile, detect_target_soc());
    }

    uintptr_t ResolvedAddresses::data_alias(uintptr_t image_addr) const {
        const auto result = data_alias_checked(
            target::KernelAddress<target::ImageAddressDomain>(image_addr));
        return result ? result->value() : 0;
    }

    std::optional<target::KernelAddress<target::DirectMapAddressDomain> >
    ResolvedAddresses::data_alias_checked(
        target::KernelAddress<target::ImageAddressDomain> image_address) const noexcept {
        const uintptr_t image = image_address.value();
        if (image < kernel::KIMAGE_TEXT_BASE) return std::nullopt;
        const uintptr_t offset = image - kernel::KIMAGE_TEXT_BASE;
        const auto physical = kernel_phys_load.checked_add(offset);
        if (!physical || physical->value() < phys_offset) return std::nullopt;
        const uintptr_t direct =
                (physical->value() - phys_offset) | kernel::P0_PAGE_OFFSET;
        if (direct < kernel::P0_PAGE_OFFSET) return std::nullopt;
        return target::KernelAddress<target::DirectMapAddressDomain>(direct);
    }

    const char *ResolvedAddresses::soc_name(const profile::TargetProfile *profile) const {
        if (soc == SocFamily::Mtk) return "mtk";
        if (soc == SocFamily::Xring) return "xring";
        if (soc == SocFamily::Unknown) return "unknown";
        const profile::kernel_offsets *values = profile->values();
        if (soc == SocFamily::Google) {
            return values && values->misc.kernel_phys_load.value_or(0) ? "google/tensor" : "tensor";
        }
        return values && !values->misc.kernel_phys_load.value_or(0) && values->uname_r &&
               std::string_view(values->uname_r).starts_with("6.12.")
                   ? "qcom/6.12"
                   : "qcom/other";
    }
} // namespace ghostlock::memory
