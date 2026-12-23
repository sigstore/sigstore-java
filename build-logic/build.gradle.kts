import org.gradle.kotlin.dsl.support.expectedKotlinDslPluginsVersion

plugins {
    `kotlin-dsl`
}

dependencies {
    implementation(project(":build-parameters"))
    // Needed for precompiled script plugins in sigstore-gradle-*
    // See https://github.com/gradle/gradle/issues/17016 regarding expectedKotlinDslPluginsVersion
    implementation("org.gradle.kotlin.kotlin-dsl:org.gradle.kotlin.kotlin-dsl.gradle.plugin:$expectedKotlinDslPluginsVersion")
    implementation("org.jetbrains.kotlin:kotlin-gradle-plugin")
    implementation("com.diffplug.spotless:com.diffplug.spotless.gradle.plugin:8.12.0")
    implementation("de.thetaphi.forbiddenapis:de.thetaphi.forbiddenapis.gradle.plugin:3.11")
    implementation("org.jetbrains.dokka-javadoc:org.jetbrains.dokka-javadoc.gradle.plugin:2.2.0")
    implementation("net.ltgt.errorprone:net.ltgt.errorprone.gradle.plugin:5.1.1")
    implementation("dev.sigstore:sigstore-gradle-sign-plugin:3.0.0-rc1")
    implementation("com.gradle.plugin-publish:com.gradle.plugin-publish.gradle.plugin:2.2.1")
    implementation("com.gradleup.nmcp:com.gradleup.nmcp.gradle.plugin:1.6.2")
}

tasks.validatePlugins {
    failOnWarning.set(true)
    enableStricterValidation.set(true)
}

// Match a JVM version supported by both the current JVM and the Kotlin Gradle plugin
// (21 normally, 17 in CIFuzz).
listOf(21, 17)
    .firstOrNull { JavaVersion.toVersion(it) <= JavaVersion.current() }
    ?.let { buildScriptJvmTarget ->
        java {
            toolchain {
                languageVersion.set(JavaLanguageVersion.of(buildScriptJvmTarget))
            }
        }
    }
