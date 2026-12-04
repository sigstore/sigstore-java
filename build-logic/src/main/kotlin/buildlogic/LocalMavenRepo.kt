package buildlogic

import org.gradle.api.Project
import org.gradle.api.attributes.Bundling
import org.gradle.api.attributes.Category
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.named
import org.gradle.process.CommandLineArgumentProvider
import java.io.File

internal fun Project.configureLocalMavenRepoDependency(
    runtimeConfigName: String,
    classpathConfigName: String,
    artifactLabel: String,
    versionSystemProperty: String,
    repoSystemProperty: String,
) {
    val runtimeConfig = configurations.create(runtimeConfigName) {
        description = "declares dependencies that will be useful for testing purposes"
        isCanBeConsumed = false
        isCanBeResolved = false
    }

    val classpathConfig = configurations.create(classpathConfigName) {
        description = "$artifactLabel in local repository for testing purposes"
        isCanBeConsumed = false
        isCanBeResolved = true
        extendsFrom(runtimeConfig)
        attributes {
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named("maven-repository"))
            attribute(Bundling.BUNDLING_ATTRIBUTE, objects.named(Bundling.EXTERNAL))
        }
    }

    tasks.named<Test>("test") {
        dependsOn(classpathConfig)
        systemProperty(versionSystemProperty, version)
        val projectDir = layout.projectDirectory.asFile
        // This adds paths to the local repositories that contain currently-built artifacts,
        // enabling testing both from Central and locally built artifacts in plugin tests.
        jvmArgumentProviders.add(
            // Gradle does not support Provider for systemProperties yet, see https://github.com/gradle/gradle/issues/12247
            CommandLineArgumentProvider {
                listOf(
                    "-D$repoSystemProperty=" +
                        classpathConfig.joinToString(File.pathSeparator) {
                            it.toRelativeString(projectDir)
                        },
                )
            },
        )
    }
}
