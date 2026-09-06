require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|

  s.name         = "react-native-nitro-bsx"
  # nitro.json's iosModuleName: the generated Swift bridge includes NitroBSX-Swift.h
  s.module_name  = "NitroBSX"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.homepage     = package["homepage"]
  s.license      = package["license"]
  s.authors      = package["author"]

  s.platforms    = { :ios => min_ios_version_supported }
  s.source       = { :git => "https://github.com/basicswap/react-native-nitro-bsx.git", :tag => "#{s.version}" }

  # scripts/build-ios.sh builds the rest of cpp/ into the xcframework and version.h
  s.source_files = ["cpp/HybridNitroBSX.{hpp,cpp}"]
  s.vendored_frameworks = "build/ios/NitroBSXCore.xcframework"

  s.pod_target_xcconfig = {
    "HEADER_SEARCH_PATHS" => "\"$(PODS_TARGET_SRCROOT)/cpp\" \"$(PODS_TARGET_SRCROOT)/cpp/contrib/secp256k1/include\" \"$(PODS_TARGET_SRCROOT)/build/ios/include\"",
  }

  load File.join(__dir__, "nitrogen/generated/ios/NitroBSX+autolinking.rb")
  add_nitrogen_files(s)

  s.dependency "React-jsi"
  s.dependency "React-callinvoker"
  install_modules_dependencies(s)
end
