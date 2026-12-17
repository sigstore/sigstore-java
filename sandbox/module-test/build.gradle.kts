plugins {
    id("application")
}

group = "com.example.sigstore-gradle-sandbox"
version = "1.0.0"

repositories {
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("dev.sigstore:sigstore-common")
    implementation("dev.sigstore:sigstore-tuf")
    implementation("dev.sigstore:sigstore-http")
    implementation("dev.sigstore:sigstore-java")
}

application {
    mainModule.set("dev.sigstore.sandbox.modular")
    mainClass.set("dev.sigstore.sandbox.modular.Main")
}

tasks.named("check") {
    dependsOn(tasks.named("run"))
}
