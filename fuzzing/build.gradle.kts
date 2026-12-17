plugins {
    id("build-logic.java")
}

dependencies {
    implementation(project(":sigstore-java"))
    implementation(project(":sigstore-tuf"))
    implementation("com.code-intelligence:jazzer-api:0.30.0")
    implementation("com.google.guava:guava:33.7.2-jre")
}

// copy to the fuzzing builder's output directory. This is an existing directory with
// files in it, so don't use sync
tasks.register<Copy>("copyToFuzzOut") {
    dependsOn(tasks.build)
    into(project.findProperty("fuzzOut") ?: project.layout.buildDirectory.dir("fuzzOut"))
    from(sourceSets.main.get().runtimeClasspath)
}
