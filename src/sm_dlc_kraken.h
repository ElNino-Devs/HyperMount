#ifndef SM_DLC_KRAKEN_H
#define SM_DLC_KRAKEN_H

#include <stddef.h>
#include <stdint.h>

// Decodes one NAPS/Kraken block payload into dst_len bytes.
// Returns 0 on success, -1 on malformed data, -2 for unsupported entropy.
int sm_dlc_kraken_decode_block(const uint8_t *payload, size_t payload_len,
                               uint32_t flags, uint32_t first_chunk_comp,
                               uint8_t *dst, size_t dst_len);

#endif
