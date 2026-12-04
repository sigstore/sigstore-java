import buildlogic.configureLocalMavenRepoDependency

plugins {
    java
}

configureLocalMavenRepoDependency(
    runtimeConfigName = "sigstoreMavenPluginRuntime",
    classpathConfigName = "sigstoreMavenPluginTestClasspath",
    artifactLabel = "sigstore-maven-plugin",
    versionSystemProperty = "sigstore.test.current.maven.plugin.version",
    repoSystemProperty = "sigstore.test.local.maven.plugin.repo",
)
