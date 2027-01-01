// See filemodel_win.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "filemodel_win.h"

#include <windows.h>

namespace horus::win {

const horus::pe::Model& fileModel() {
    static const horus::pe::Model model = [] {
        horus::pe::Model m;
        if (const HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(201), MAKEINTRESOURCEW(10)))   // 10: RT_RCDATA
            if (const HGLOBAL g = LoadResource(nullptr, r))
                if (const void* p = LockResource(g)) m.load(std::string(static_cast<const char*>(p), SizeofResource(nullptr, r)));
        return m;
    }();
    return model;
}

}  // namespace horus::win
