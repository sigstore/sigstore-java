plugins {
    id("com.gradle.plugin-publish")
    id("build-logic.build-params")
    id("build-logic.kotlin")
    id("org.gradle.kotlin.kotlin-dsl") // this is 'kotlin-dsl' without version
    id("build-logic.reproducible-builds")
    id("org.jetbrains.dokka-javadoc")
    id("build-logic.publish-to-central")
    id("build-logic.depends-on-local-sigstore-java-repo")
}

tasks.validatePlugins {
    failOnWarning.set(true)
    enableStricterValidation.set(true)
}

java {
    if (!buildParameters.skipJavadoc) {
        // Workaround https://github.com/gradle/gradle/issues/21933, so it adds javadocElements configuration
        withJavadocJar()
    }
}

val dokkaJar = tasks.register("dokkaJar", Jar::class) {
    group = LifecycleBasePlugin.BUILD_GROUP
    description = "Assembles a jar archive containing javadoc"
    from(tasks.dokkaGeneratePublicationJavadoc)
    archiveClassifier.set("javadoc")
}

if (!buildParameters.skipJavadoc) {
    configurations[JavaPlugin.JAVADOC_ELEMENTS_CONFIGURATION_NAME].outgoing.artifact(dokkaJar)
}
