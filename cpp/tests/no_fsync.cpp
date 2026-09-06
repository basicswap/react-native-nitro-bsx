/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// Nothing in the suite needs durability, and on a disk-backed /tmp sqlite's
// syncs are most of its run.
extern "C" int fsync(int) { return 0; }
extern "C" int fdatasync(int) { return 0; }
