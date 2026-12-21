/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Stock effective AVD allowed-bitmap recorder for SUSFS selinux_hide.
 *
 * Injected into KernelSU/kernel/selinux/sepolicy.c under CONFIG_KSU_SUSFS.
 * Before add_rule_raw() mutates an AVTAB_ALLOWED entry, this helper captures
 * the full pre-modification allowed bitmap (including permissions inherited
 * from all attributes via policydb->type_attr_map_array) and records it in
 * SUSFS's first-write-wins SUS_AVD_ALLOWED_HLIST.
 *
 * Locking discipline:
 *   susfs_is_sus_type_rcu() requires rcu_read_lock(), whereas
 *   susfs_add_sus_avd_allowed_by_type() acquires a sleeping mutex. Always
 *   release RCU before recording into SUSFS.
 *
 * Scope note:
 *   Android AOSP SELinux policies do not use conditional booleans (cond_list
 *   is empty), so walking db->te_avtab matches stock context_struct_compute_av.
 *   Single-sided attribute rules (attr -> concrete or concrete -> attr) are
 *   expanded across concrete member types; attr -> attr rules are skipped to
 *   bound memory and runtime away from O(N^2) blowup.
 */

extern bool susfs_is_sus_type_rcu(u32 type_value);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)
static bool ksu_susfs_is_custom_type(u32 type_value)
{
	bool is_custom;

	rcu_read_lock();
	is_custom = susfs_is_sus_type_rcu(type_value);
	rcu_read_unlock();
	return is_custom;
}

static u32 ksu_susfs_compute_effective_allowed(struct policydb *db,
					       u32 s_val, u32 t_val,
					       u16 c_val)
{
	struct ebitmap *sattr;
	struct ebitmap *tattr;
	struct ebitmap_node *snode, *tnode;
	unsigned int i, j;
	struct avtab_key avkey;
	struct avtab_node *avnode;
	u32 allowed = 0;

	if (!db || !db->type_attr_map_array)
		return 0;
	if (!s_val || !t_val || s_val > db->p_types.nprim || t_val > db->p_types.nprim)
		return 0;

	sattr = &db->type_attr_map_array[s_val - 1];
	tattr = &db->type_attr_map_array[t_val - 1];
	avkey.target_class = c_val;
	avkey.specified = AVTAB_ALLOWED;

	ebitmap_for_each_positive_bit(sattr, snode, i) {
		avkey.source_type = (u16)(i + 1);
		ebitmap_for_each_positive_bit(tattr, tnode, j) {
			avkey.target_type = (u16)(j + 1);
			avnode = avtab_search_node(&db->te_avtab, &avkey);
			if (avnode)
				allowed |= avnode->datum.u.data;
		}
	}
	return allowed;
}

static void ksu_susfs_record_concrete_pair(struct policydb *db,
					   u32 s_val, u32 t_val, u16 c_val)
{
	u32 orig_allowed;

	orig_allowed = ksu_susfs_compute_effective_allowed(db, s_val, t_val, c_val);
	susfs_add_sus_avd_allowed_by_type(s_val, t_val, c_val, orig_allowed);
}

static void ksu_susfs_expand_attr_side(struct policydb *db,
				       u32 attr_val, u32 fixed_val,
				       u16 c_val, bool attr_is_src)
{
	u32 idx;

	if (!db->type_attr_map_array || !db->type_val_to_struct)
		return;
	if (!attr_val || attr_val > db->p_types.nprim)
		return;

	for (idx = 0; idx < db->p_types.nprim; idx++) {
		struct type_datum *td = db->type_val_to_struct[idx];

		if (!td || td->attribute)
			continue;
		if (!ebitmap_get_bit(&db->type_attr_map_array[idx], attr_val - 1))
			continue;
		if (ksu_susfs_is_custom_type(td->value))
			continue;
		if (attr_is_src)
			ksu_susfs_record_concrete_pair(db, td->value, fixed_val, c_val);
		else
			ksu_susfs_record_concrete_pair(db, fixed_val, td->value, c_val);
	}
}

static void ksu_susfs_record_orig_avd(struct policydb *db,
				      struct type_datum *src,
				      struct type_datum *tgt,
				      struct class_datum *cls)
{
	if (!db || !src || !tgt || !cls)
		return;
	if (ksu_susfs_is_custom_type(src->value) || ksu_susfs_is_custom_type(tgt->value))
		return;

	if (!src->attribute && !tgt->attribute) {
		ksu_susfs_record_concrete_pair(db, src->value, tgt->value, (u16)cls->value);
		return;
	}

	if (src->attribute && !tgt->attribute)
		ksu_susfs_expand_attr_side(db, src->value, tgt->value, (u16)cls->value, true);
	else if (!src->attribute && tgt->attribute)
		ksu_susfs_expand_attr_side(db, tgt->value, src->value, (u16)cls->value, false);
}
#endif
