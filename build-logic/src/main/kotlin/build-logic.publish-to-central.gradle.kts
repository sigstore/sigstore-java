plugins {
    id("java-library")
    id("maven-publish")
    id("com.gradleup.nmcp")
}

val localRepoElements = configurations.create("localRepoElements") {
    isCanBeConsumed = true
    isCanBeResolved = false
    description =
        "Shares local maven repository directory that contains the artifacts produced by the current project"
    attributes {
        attribute(Category.CATEGORY_ATTRIBUTE, objects.named("maven-repository"))
        attribute(Bundling.BUNDLING_ATTRIBUTE, objects.named(Bundling.EXTERNAL))
    }
}

val localRepoDir = layout.buildDirectory.dir("local-maven-repo")

val repoUrl = "https://github.com/sigstore/sigstore-java"

publishing {
    repositories {
        maven {
            name = "tmp-maven"
            url = uri(localRepoDir)
        }
    }
    publications.withType<MavenPublication>().configureEach {
        // Use the resolved versions in pom.xml
        // Gradle might have different resolution rules, so we set the versions
        // that were used in Gradle build/test.
        versionMapping {
            usage(Usage.JAVA_RUNTIME) {
                fromResolutionResult()
            }
            usage(Usage.JAVA_API) {
                fromResolutionOf("runtimeClasspath")
            }
        }
        pom {
            name.set(
                (project.findProperty("artifact.name") as? String)
                    ?: project.name,
            )
            // This code might be executed before project-related build.gradle.kts is evaluated
            // So we delay access to project.description
            description.set(
                project.provider { project.description },
            )
            inceptionYear.set("2022")
            url.set(repoUrl)
            organization {
                name.set("Sigstore")
                url.set("https://sigstore.dev")
            }
            developers {
                developer {
                    organization.set("Sigstore authors")
                    organizationUrl.set("https://sigstore.dev")
                }
            }
            issueManagement {
                system.set("GitHub Issues")
                url.set("$repoUrl/issues")
            }
            licenses {
                license {
                    name.set("Apache-2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                }
            }
            scm {
                connection.set("scm:git:$repoUrl.git")
                developerConnection.set("scm:git:$repoUrl.git")
                url.set(repoUrl)
                tag.set("HEAD")
            }
        }
    }
}

localRepoElements.outgoing.artifact(localRepoDir) {
    builtBy(tasks.named("publishAllPublicationsToTmp-mavenRepository"))
}

val cleanLocalRepository = tasks.register("cleanLocalRepository", Delete::class) {
    description = "Clears local-maven-repo so timestamp-based snapshot artifacts do not consume space"
    delete(localRepoDir)
}

tasks.withType<PublishToMavenRepository>()
    .matching { it.name.endsWith("PublicationToTmp-mavenRepository") }
    .configureEach {
        dependsOn(cleanLocalRepository)
    }
