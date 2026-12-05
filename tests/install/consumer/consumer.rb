require "fndsa"

signing_key, verifying_key = Falcon.keygen("\x2a".b * 32, degree: 512)
signature = signing_key.sign("message", context: "context")
raise "signature rejected" unless verifying_key.verify(signature, "message", context: "context")
raise "another message verified" if verifying_key.verify(signature, "other", context: "context")
puts "ruby: keygen, sign and verify ok (#{signature.bytesize} byte signature, #{$LOADED_FEATURES.grep(/fndsa\.rb$/).first})"
