// CI helper only: an unsigned program that waits a number of seconds, so the scan can see it running from a user folder.
#include <chrono>
#include <cstdlib>
#include <thread>
int main(int argc, char** argv) {
    std::this_thread::sleep_for(std::chrono::seconds(argc > 1 ? std::atoi(argv[1]) : 60));
    return 0;
}
