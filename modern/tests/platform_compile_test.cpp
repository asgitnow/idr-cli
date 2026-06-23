#include <idr/platform.h>

#include <cassert>
#include <utility>

int main() {
    idr::IdrString name{"System.SysUtils"};
    assert(name == "System.SysUtils");

    idr::IdrVector<int> values{1, 2, 3};
    assert(values.size() == 3);

    idr::IdrUniquePtr<int> value = std::make_unique<int>(42);
    assert(*value == 42);

    return 0;
}
