import * as RNFS from "@dr.pogodin/react-native-fs";

import NitroBSX from "../../src/NativeNitroBSX";
import { loadOrCreateMainKeyPassword } from "./auth";

const initBSXConfig = async () => {
  console.log("Initialising BSX Config.");
  if (NitroBSX.isRunning()) {
    throw new Error("BSX Module is already running");
  }

  console.log("RNFS.DocumentDirectoryPath  " + RNFS.DocumentDirectoryPath);
  const data_dir = RNFS.DocumentDirectoryPath + "/mbsx";

  if (!(await RNFS.exists(data_dir))) {
    console.log("Creating datadir");
    await RNFS.mkdir(data_dir);
  }

  const rv1 = NitroBSX.setDataDir(data_dir);
  console.log("NitroBSX setDataDir " + rv1);

  const config_path = data_dir + "/config.json";
  const example_data = {
    debug: true,
    chain: "regtest",
    client: "example",
    bridge_host: "10.0.2.2",
    bridge_pubkey:
      "0349fcd0a8e2d7e9472e757d34758f61d1980097326dd7823bfd00072717518a49",
    check_update_seconds: 3,
    resend_msg_seconds: 10,
    coins: {
      ltc: {
        enabled: true,
        wallet: { type: "debug" },
        electrumx: [
          {
            url: "tcp://10.0.2.2:50004",
            haveverbosetx: false,
          },
        ],
      },
      btc: {
        enabled: true,
        wallet: { type: "debug" },
        electrumx: [
          {
            url: "tcp://10.0.2.2:50001",
          },
        ],
      },
    },
  };
  if (await RNFS.exists(config_path)) {
    console.log("Config file exists.");
  }
  //else
  {
    try {
      const content = JSON.stringify(example_data, null, 4);
      await RNFS.writeFile(config_path, content, "utf8");
      console.log("File written successfully");
    } catch (err: any) {
      console.error("Failed to write file:", err.message);
    }
  }
};

const resetBSXState = async () => {
  console.log("Reset BSX State.");

  if (NitroBSX.isRunning()) {
    console.log("Module already running, skipping reset.");
    return { result: "ok" };
  }

  //NativeLocalStorage.clear();
  const data_dir = RNFS.DocumentDirectoryPath + "/mbsx";
  const db_path = data_dir + "/db.sqlite";
  if (await RNFS.exists(db_path)) {
    console.warn("Removing DB file.");
    await RNFS.unlink(db_path);
  }
  return { result: "ok" };
};

export const startBSX = async () => {
  try {
    // Reset for tests
    await resetBSXState();
    await initBSXConfig();
    // Before initialise(): it decides what the stored extkey is sealed with, and
    // the module reads it while loading that key.
    NitroBSX.setMainKeyPassword(await loadOrCreateMainKeyPassword());
    const rv = await NitroBSX.initialise();
    console.log("NitroBSX initialised " + rv);
  } catch (error: any) {
    console.error("NitroBSX error:", error.message);
  }
};
