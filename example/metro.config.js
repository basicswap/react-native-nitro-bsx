const { getDefaultConfig, mergeConfig } = require("@react-native/metro-config");
const path = require("path");

// 1. Identify the root of the library (parent of the example folder)
const root = path.resolve(__dirname, "..");

/**
 * Metro configuration
 * https://reactnative.dev/docs/metro
 *
 * @type {import('metro-config').MetroConfig}
 */
const config = {
  // 2. Tell Metro to watch the library source files in the parent directory
  watchFolders: [root],

  resolver: {
    // 3. Ensure the example app uses its own node_modules first,
    // but can fall back to the root if necessary
    nodeModulesPaths: [
      path.resolve(__dirname, "node_modules"),
      path.resolve(root, "node_modules"),
    ],
  },
};

module.exports = mergeConfig(getDefaultConfig(__dirname), config);
