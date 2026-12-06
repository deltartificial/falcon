plugins {
    kotlin("jvm") version "2.5.0" apply false
}

// Maven publications: sources and javadoc jars, the POM, the staging repository build/staging
// (gradle publishAllPublicationsToStagingRepository, the release's Maven Central bundle) and
// signatures when FALCON_SIGNING_KEY (an ASCII-armored secret key) is set.
subprojects {
    plugins.withId("maven-publish") {
        apply(plugin = "signing")
        extensions.configure<JavaPluginExtension> {
            withSourcesJar()
            withJavadocJar()
        }
        tasks.withType<Javadoc>().configureEach {
            (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:none", true)
            (options as StandardJavadocDocletOptions).addBooleanOption("quiet", true)
        }
        val publishing = extensions.getByType<PublishingExtension>()
        publishing.repositories.maven {
            name = "staging"
            url = uri(rootProject.layout.buildDirectory.dir("staging"))
        }
        publishing.publications.withType<MavenPublication>().configureEach {
            pom {
                name = project.name
                description = "FN-DSA (Falcon) signatures over the C ABI of the Zig library"
                url = "https://github.com/deltartificial/zig-fn-dsa"
                licenses {
                    license {
                        name = "MIT License"
                        url = "https://opensource.org/license/mit"
                    }
                    license {
                        name = "Apache License, Version 2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0"
                    }
                }
                scm {
                    url = "https://github.com/deltartificial/zig-fn-dsa"
                    connection = "scm:git:https://github.com/deltartificial/zig-fn-dsa.git"
                }
            }
        }
        val signingKey = providers.environmentVariable("FALCON_SIGNING_KEY").orNull
        if (!signingKey.isNullOrEmpty()) {
            extensions.configure<SigningExtension> {
                useInMemoryPgpKeys(signingKey, providers.environmentVariable("FALCON_SIGNING_PASSWORD").orNull)
                sign(publishing.publications)
            }
        }
    }
}
