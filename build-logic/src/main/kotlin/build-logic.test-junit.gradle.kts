import de.thetaphi.forbiddenapis.gradle.CheckForbiddenApisExtension

plugins {
    `java-library`
    id("build-logic.testing")
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter-api")
    testImplementation("org.junit.jupiter:junit-jupiter-params")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.assertj:assertj-core")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

plugins.withId("de.thetaphi.forbiddenapis") {
    configure<CheckForbiddenApisExtension> {
        signaturesFiles += files("$rootDir/config/forbiddenApis-junit4.txt")
    }
}
