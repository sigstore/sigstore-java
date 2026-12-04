package buildlogic

import buildparameters.BuildParametersExtension
import org.gradle.api.InvalidUserDataException
import org.gradle.api.JavaVersion
import org.gradle.api.provider.Provider
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.jvm.toolchain.JavaLauncher
import org.gradle.jvm.toolchain.JavaToolchainService
import org.gradle.jvm.toolchain.JavaToolchainSpec
import org.gradle.jvm.toolchain.JvmImplementation
import org.gradle.jvm.toolchain.JvmVendorSpec

class ToolchainProperties(
    val version: Int,
    val vendor: String?,
    val implementation: String?,
)

// TODO: update when ossfuzz bumps Java to 21, see https://github.com/google/oss-fuzz/issues/14266
val BuildParametersExtension.buildJdk: ToolchainProperties?
    get() =
        (
            17.takeIf { System.getenv("CIFUZZ").equals("true", ignoreCase = true) }
                ?: jdkBuildVersion.takeIf { it != 0 }
        )?.let { ToolchainProperties(it, jdkBuildVendor.orNull, jdkBuildImplementation.orNull) }

val BuildParametersExtension.buildJdkVersion: Int
    get() = buildJdk?.version ?: JavaVersion.current().majorVersion.toInt()

val BuildParametersExtension.testJdk: ToolchainProperties?
    get() {
        val requestedVersion = jdkTestVersion.orNull?.takeIf { it != 0 }
        val finalVersion = requestedVersion ?: buildJdkVersion
        if (finalVersion < 17) {
            throw InvalidUserDataException("Unit tests require at least Java 17. Resolved: $finalVersion")
        }
        return requestedVersion?.let { ToolchainProperties(it, jdkTestVendor.orNull, jdkTestImplementation.orNull) }
            ?: buildJdk
    }

val BuildParametersExtension.testJdkVersion: Int
    get() = testJdk?.version ?: buildJdkVersion

fun JavaToolchainService.launcherFor(jdk: ToolchainProperties): Provider<JavaLauncher> =
    launcherFor {
        configureToolchain(jdk)
    }

fun JavaToolchainSpec.configureToolchain(jdk: ToolchainProperties?) {
    if (jdk == null) {
        return
    }
    languageVersion.set(JavaLanguageVersion.of(jdk.version))
    jdk.vendor?.let {
        vendor.set(JvmVendorSpec.matching(it))
    }
    if (jdk.implementation.equals("J9", ignoreCase = true)) {
        implementation.set(JvmImplementation.J9)
    }
}
