#include "idr/pe.h"

int main() {
    idr::PeImage pe;
    idr::PeLoadOptions opts{};
    opts.load_exports = false;
    opts.load_imports = false;
    (void)pe.loadFromFile("missing.exe", opts);
    return 0;
}
