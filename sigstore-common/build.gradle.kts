plugins {
    id("build-logic.java-published-library")
}

description = "Common utilities for Sigstore Java"

tasks.jar {
    manifest {
        attributes["Automatic-Module-Name"] = "dev.sigstore.common"
    }
}

dependencies {
    api("com.google.code.gson:gson:2.15.0")
}

spotless {
    java {
        targetExclude(
            "build/**/*.java",
        )
    }
}
