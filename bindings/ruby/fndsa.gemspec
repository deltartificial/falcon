require_relative "lib/fndsa/version"

Gem::Specification.new do |spec|
  spec.name = "fndsa"
  spec.version = Falcon::VERSION
  spec.summary = "FN-DSA (Falcon) signatures over the Zig library's C ABI, through fiddle"
  spec.authors = ["falcon contributors"]
  spec.required_ruby_version = ">= 2.6"
  spec.files = Dir["lib/**/*.rb", "lib/*.{so,dylib,dll}", "README.md"]
  spec.homepage = "https://github.com/deltartificial/falcon"
  spec.add_dependency "fiddle", "~> 1.0"
end
