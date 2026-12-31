// Switching Horus's DNS off must give back what the person had (1.4.1 always went to automatic).
#include "horus/dns.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)
using namespace horus::dns;
using V = std::vector<std::string>;

int main() {
    CHECK(parse("8.8.8.8,1.1.1.1") == V({"8.8.8.8", "1.1.1.1"}) && parse("8.8.8.8 1.1.1.1") == V({"8.8.8.8", "1.1.1.1"}));
    CHECK(parse("").empty() && parse("0.0.0.0").empty() && parse("1.2.3").empty() && parse("1.2.3.4.5").empty() && parse("1.2.3.256").empty());
    CHECK(parse("8.8.8.8 & calc.exe,1.1.1.1\" x") == V({"8.8.8.8"}));   // only addresses ever reach a command line
    for (const char* n : {"family", "security", "adblock", "adblock-family"}) CHECK(preset(n).size() == 2 && isOurs(preset(n)));
    CHECK(preset("dhcp").empty() && !isOurs({}) && !isOurs({"8.8.8.8"}) && !isOurs({"94.140.14.14"}));

    // the person's own servers: on, then off
    const V mine = {"192.168.1.5", "8.8.8.8", "8.8.4.4"};
    auto kept = remember(std::nullopt, mine);
    CHECK(kept && *kept == "192.168.1.5,8.8.8.8,8.8.4.4");
    CHECK(restore(kept, preset("adblock")).change && restore(kept, preset("adblock")).servers == mine);
    // on, then the family one, then off: still the person's own
    CHECK(!remember(kept, preset("adblock")));
    CHECK(restore(kept, preset("family")).servers == mine);
    // automatic before: automatic after
    kept = remember(std::nullopt, {});
    CHECK(kept && kept->empty() && restore(kept, preset("security")).change && restore(kept, preset("security")).servers.empty());
    // the person changed it by hand since: theirs, left alone; and it is what is remembered next time
    CHECK(!restore(std::string("8.8.8.8"), {"208.67.222.222"}).change && !restore(std::string("8.8.8.8"), {}).change);
    CHECK(remember(std::string("8.8.8.8"), {"208.67.222.222"}) == std::string("208.67.222.222"));
    // switched on by 1.4.1, which remembered nothing: automatic
    CHECK(remember(std::nullopt, preset("adblock")) == std::string() && restore(std::nullopt, preset("adblock")).change);

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
