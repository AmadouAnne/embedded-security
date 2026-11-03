# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#
# Timing study v2 (kyber-sca): common/dudect_v2.c built against every ML-KEM implementation
# (clean, m4fspeed, m4fstack x 512/768/1024) plus the KyberSlash positive control
# (ml-kem-512/m4fspeedks), each with the three class-1 inputs (DUDECT_CLASS=1,2,3).
# Produces elf/<scheme>_dudectv2c<k>.elf. The scheme's own -I/MUPQ_NAMESPACE pattern variables
# (mupq/mk/schemes.mk) apply automatically to these target names.

DUDECT_V2_SCHEMES := \
	mupq_pqclean_crypto_kem_ml-kem-512_clean  crypto_kem_ml-kem-512_m4fspeed  crypto_kem_ml-kem-512_m4fstack \
	mupq_pqclean_crypto_kem_ml-kem-768_clean  crypto_kem_ml-kem-768_m4fspeed  crypto_kem_ml-kem-768_m4fstack \
	mupq_pqclean_crypto_kem_ml-kem-1024_clean crypto_kem_ml-kem-1024_m4fspeed crypto_kem_ml-kem-1024_m4fstack \
	crypto_kem_ml-kem-512_m4fspeedks
DUDECT_V2_CLASSES := 1 2 3 4 5

define dudect_v2_rule
elf/$(1)_dudectv2c$(2).elf: LDLIBS+=-l$(1)
elf/$(1)_dudectv2c$(2).elf: CPPFLAGS+=-DDUDECT_CLASS=$(2) -DDUDECT_SCHEME_NAME=\"$(1)\"
elf/$(1)_dudectv2c$(2).elf: common/dudect_v2.c obj/lib$(1).a $$(LINKDEPS) $$(CONFIG)
	$$(compiletest)
dudect-v2: bin/$(1)_dudectv2c$(2).hex
endef

$(foreach s,$(DUDECT_V2_SCHEMES),$(foreach c,$(DUDECT_V2_CLASSES),$(eval $(call dudect_v2_rule,$(s),$(c)))))
.PHONY: dudect-v2
