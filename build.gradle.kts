// codeql java version hint: languageVersion = JavaLanguageVersion.of(21)
// https://github.com/github/codeql-action/issues/1855

plugins {
    id("com.gradleup.nmcp.aggregation") version "1.6.2"
    // The Kotlin Gradle plugin was loaded multiple times in different subprojects, which is not supported and may break the build.
    `embedded-kotlin` apply false
    // The Spotless plugin uses a shared build service. Load it at the root project level to avoid classloader collision in subprojects.
    id("com.diffplug.spotless") version "8.12.0" apply false
}

val calculatedVersion = property("version") as String + (if (hasProperty("release")) "" else "-SNAPSHOT")

allprojects {
    version = calculatedVersion
}

// Workaround for https://github.com/diffplug/spotless/issues/3067:
// Spotless hooks each project's clean task to close its shared FeatureClassLoader cache,
// which races with spotless* tasks running concurrently in other subprojects under
// org.gradle.parallel=true.
val allCleanTasks = subprojects.map { sub -> sub.tasks.named { it == "clean" } }
subprojects {
    tasks.named { it.startsWith("spotless") }.configureEach {
        mustRunAfter(allCleanTasks)
    }
}

val parameters = tasks.register("parameters") {
    group = HelpTasksPlugin.HELP_GROUP
    description = "Displays build parameters (i.e. -P flags) that can be used to customize the build"
    dependsOn(gradle.includedBuild("build-logic").task(":build-parameters:parameters"))
}

nmcpAggregation {
    centralPortal {
        username = providers.environmentVariable("CENTRAL_PORTAL_USERNAME")
        password = providers.environmentVariable("CENTRAL_PORTAL_PASSWORD")
        publishingType = "USER_MANAGED"
        publicationName = "sigstore java $version"
    }
}

dependencies {
    nmcpAggregation(project(":sigstore-common"))
    nmcpAggregation(project(":sigstore-http"))
    nmcpAggregation(project(":sigstore-tuf"))
    nmcpAggregation(project(":sigstore-java"))
    nmcpAggregation(project(":sigstore-maven-plugin"))
}
