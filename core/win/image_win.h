// Pictures to grey pixels on Windows (WIC): PNG, JPEG, BMP, GIF, TIFF, HEIF/WebP where Windows has the codec.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace horus::win {

/** Reads a picture file into 8-bit grey pixels; false if Windows cannot read it. At most 40 megapixels. */
bool loadGrey(const std::wstring& path, std::vector<uint8_t>& grey, int& width, int& height);
/** The same from bytes in memory (a picture from the clipboard). */
bool loadGreyFromMemory(const std::vector<uint8_t>& bytes, std::vector<uint8_t>& grey, int& width, int& height);

}  // namespace horus::win
