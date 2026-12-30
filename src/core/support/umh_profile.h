/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GHOSTLOCK_SUPPORT_UMH_PROFILE_H
#define GHOSTLOCK_SUPPORT_UMH_PROFILE_H

/*
 * Shared JSON -> umh_core_facts mapper for the `umh` profile block (both
 * `ghostlock.umh` and `timer.umh`). C11, linked by both libghostlock and the
 * standalone timer tool so both engines read identical UMH facts and share one
 * host-selection rule (policy-approved host: key_gc only).
 */

#include <stddef.h>

#include "profile/json.h"
#include "support/umh_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Shared strict key whitelists for the umh block and its sub-objects. */
extern const char *const umh_profile_keys[];
extern const size_t umh_profile_keys_count;
extern const char *const umh_profile_sub_keys[];
extern const size_t umh_profile_sub_keys_count;
extern const char *const umh_profile_comp_keys[];
extern const size_t umh_profile_comp_keys_count;
extern const char *const umh_profile_host_keys[];
extern const size_t umh_profile_host_keys_count;
extern const char *const umh_profile_orig_keys[];
extern const size_t umh_profile_orig_keys_count;
/* Allowed keys of `umh.host` in legacy profiles (binder siblings parse). */
extern const char *const umh_profile_host_names[];
extern const size_t umh_profile_host_names_count;

/* Fills `out` with every field present in `umh_obj` and returns:
 *   0: complete core layout and a key_gc host with symbol != 0 and
 *      restorable == true (caller checks umh_core_host_restorable() too for
 *      has[] completeness);
 *  -1: malformed field type / out-of-range offset (*bad_field set to field name
 *      when bad_field is non-NULL);
 *  -2: missing core layout member, or no usable restorable key_gc host.
 */
int umh_profile_map(const struct gl_json_value *umh_obj,
                    struct umh_core_facts *out, const char **bad_field);

#ifdef __cplusplus
}
#endif

#endif /* GHOSTLOCK_SUPPORT_UMH_PROFILE_H */
