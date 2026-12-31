// The app's real verdict function, fed with what the dataset records about a file: its byte counts, the functions it
// imports, whether it is signed. The file itself is not needed.
#include "horus/av.h"
#include <cstring>
extern "C" int horus_score(const double* hist, const char* apis, int isSigned, int known, int web) {
    double total = 0; for (int i = 0; i < 256; ++i) total += hist[i];
    std::string b = "MZ"; b.append(62, '\0');
    const double size = 262144;
    if (total > 0) for (int i = 0; i < 256; ++i) b.append(static_cast<size_t>(hist[i] / total * size + 0.5), static_cast<char>(i));
    b += apis;
    return horus::av::analyze("file.exe", b, isSigned != 0, known != 0, web != 0).score;
}
