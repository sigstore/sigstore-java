import buildlogic.buildJdk
import buildlogic.configureToolchain
import buildlogic.filterEolSimple
import buildlogic.launcherFor
import buildlogic.testJdk

plugins {
    `java-base`
    id("com.diffplug.spotless")
    id("build-logic.build-params")
    id("build-logic.testing")
    id("build-logic.errorprone")
    id("build-logic.forbidden-apis")
}

java {
    toolchain {
        configureToolchain(buildParameters.buildJdk)
    }
}

tasks.withType<JavaExec>().configureEach {
    buildParameters.testJdk?.let {
        javaLauncher.convention(javaToolchains.launcherFor(it))
    }
}

spotless {
    kotlinGradle {
        target("*.gradle.kts") // default target for kotlinGradle
        ktlint()
    }
    format("misc") {
        target("*.md", ".gitignore", "**/*.yaml")

        trimTrailingWhitespace()
        leadingTabsToSpaces()
        endWithNewline()
    }
    java {
        googleJavaFormat("1.35.0")
        licenseHeaderFile("$rootDir/config/licenseHeader")
        // Note if submodule needs to add more exclusions, it should list ALL of them since
        // Spotless does not have "addTargetExclude" method
        targetExclude("build/**/*.java")
    }
}

tasks.withType<JavaCompile>().configureEach {
    inputs.property("java.version", System.getProperty("java.version"))
    inputs.property("java.vm.version", System.getProperty("java.vm.version"))
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:deprecation")
    if (buildParameters.failOnJavacWarning) {
        options.compilerArgs.add("-Werror")
    }
    options.release.set(buildParameters.targetJavaVersion)
}

plugins.withId("java") {
    tasks.named<JavaCompile>("compileTestJava") {
        options.release.set(17)
    }
}

tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).apply {
        addStringOption("sourcepath", "src/main/java")
        // intentionally ignore missing errors for now
        addBooleanOption("Xdoclint:all,-missing", true)
        if (buildParameters.failOnJavadocWarning) {
            // See JDK-8200363 (https://bugs.openjdk.java.net/browse/JDK-8200363)
            // for information about the -Xwerror option.
            addBooleanOption("Xwerror", true)
        }
    }
}

// Add default license/notice when missing (e.g. see :src:config that overrides LICENSE)

tasks.withType<Jar>().configureEach {
    into("META-INF") {
        filterEolSimple("crlf")
        from("$rootDir/LICENSE")
        from("$rootDir/NOTICE")
    }
    manifest {
        attributes["Bundle-License"] = "Apache-2.0"
        attributes["Specification-Title"] = project.name + " " + project.description
        attributes["Specification-Vendor"] = "dev.sigstore"
        attributes["Implementation-Vendor"] = "dev.sigstore"
        attributes["Implementation-Vendor-Id"] = "dev.sigstore"
        // Implementation-Version is not here to make jar reproducible across versions
    }
}
