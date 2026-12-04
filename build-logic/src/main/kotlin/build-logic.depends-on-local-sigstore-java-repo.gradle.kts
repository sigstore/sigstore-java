import buildlogic.configureLocalMavenRepoDependency

plugins {
    java
}

configureLocalMavenRepoDependency(
    runtimeConfigName = "sigstoreJavaRuntime",
    classpathConfigName = "sigstoreJavaTestClasspath",
    artifactLabel = "sigstore-java",
    versionSystemProperty = "sigstore.test.current.version",
    repoSystemProperty = "sigstore.test.local.maven.repo",
)
