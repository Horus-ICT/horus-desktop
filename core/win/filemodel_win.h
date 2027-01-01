// The file model shipped inside this program.
#pragma once
#include "horus/filemodel.h"

namespace horus::win {

/** Read once. Not ready() only if the program was built without it. */
const horus::pe::Model& fileModel();

}  // namespace horus::win
