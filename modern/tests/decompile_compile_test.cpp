#include "idr/decompile.h"

int main() {
    idr::decompile::DecompileItem item{};
    idr::decompile::initItem(&item);
    idr::decompile::BjlInfo bjl{};
    idr::decompile::LoopInfo loop{};
    idr::decompile::DecompileSession* session = idr::decompile::DecompileSession::current();
    (void)session;
    (void)bjl;
    (void)loop;
    return 0;
}
