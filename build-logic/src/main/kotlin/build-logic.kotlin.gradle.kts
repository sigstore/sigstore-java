import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

plugins {
    id("java-library")
    id("build-logic.build-params")
    id("build-logic.java")
    id("build-logic.testing")
    kotlin("jvm")
}

java {
    withSourcesJar()
}

spotless {
    kotlin {
        target("src/**/*.kt", "src/**/*.gradle.kts")
        licenseHeaderFile("$rootDir/config/licenseHeader", "[A-Za-z@]")
        trimTrailingWhitespace()
        endWithNewline()
    }
}

tasks.named<KotlinJvmCompile>("compileKotlin") {
    compilerOptions {
        val targetJdkRelease = buildParameters.targetJavaVersion.toString()
        freeCompilerArgs.add("-Xjdk-release=$targetJdkRelease")
        jvmTarget.set(JvmTarget.fromTarget(targetJdkRelease))
    }
}

tasks.named<KotlinJvmCompile>("compileTestKotlin") {
    compilerOptions {
        freeCompilerArgs.add("-Xjdk-release=17")
        jvmTarget.set(JvmTarget.JVM_17)
    }
}
