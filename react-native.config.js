// https://github.com/react-native-community/cli/blob/main/docs/dependencies.md

module.exports = {
  dependency: {
    platforms: {
      /**
       * @type {import("@react-native-community/cli-types").IOSDependencyParams}
       */
      ios: {},
      /**
       * @type {import("@react-native-community/cli-types").AndroidDependencyParams}
       */
      // A plain gradle library module now. The cxxModule* keys were for react
      // native's C++ TurboModule autolinking, which nitro replaces: the hybrid
      // object is registered by the generated NitroBSXOnLoad instead.
      // Named explicitly rather than left to the cli's class scanner: the
      // package exists only to load the native library, so a miss would show up
      // as an empty HybridObjectRegistry at runtime rather than a build error.
      android: {
        sourceDir: "android",
        packageImportPath: "import com.nitrobsx.NitroBSXPackage;",
        packageInstance: "new NitroBSXPackage()",
      },
    },
  },
};
