plugins {
    `java-library`
    id("software.amazon.smithy.gradle.smithy-base")
    application
}

// The S3EC version to build against. aws-crypto-tools-commons' orchestrator
// passes -PesdkVersion with the version it built from this repository and
// installed to the local Maven repository. Otherwise, use this repository's
// version from its pom.xml (install it first with `mvn install`).
val s3ecVersion: String = providers.gradleProperty("esdkVersion").orNull
    ?: Regex("<version>(.*?)</version>").find(file("../../pom.xml").readText())?.groupValues?.get(1)
    ?: throw GradleException("Could not read the S3EC version from ../../pom.xml; pass -PesdkVersion=<version>")

// The Smithy model lives in aws-crypto-tools-commons (s3ec/test-server/model),
// and this repository keeps no copy. The orchestrator passes -PmodelDir; pass
// it yourself when you build the server on its own.
val modelDir: String = providers.gradleProperty("modelDir").orNull
    ?: throw GradleException("Pass -PmodelDir=<path to aws-crypto-tools-commons>/s3ec/test-server/model")

dependencies {
    val smithyJavaVersion: String by project

    smithyBuild("software.amazon.smithy.java:plugins:$smithyJavaVersion")

    implementation("software.amazon.smithy:smithy-rules-engine:1.59.0")
    implementation("software.amazon.smithy.java:server-netty:$smithyJavaVersion")
    implementation("software.amazon.smithy.java:aws-server-restjson:$smithyJavaVersion")

    // S3EC from the local Maven repository (installed by mvn install)
    implementation("software.amazon.encryption.s3:amazon-s3-encryption-client-java:$s3ecVersion")
}

// Use that application plugin to start the service via the `run` task.
application {
    mainClass = "software.amazon.encryption.s3.S3ECJavaTestServer"
}

// aws-crypto-tools-commons' orchestrator starts the server with
// `./gradlew runServer --args=<port>`.
tasks.register<JavaExec>("runServer") {
    group = "application"
    description = "Starts the server. Pass the port with --args=<port> (default 8094)."
    mainClass.set(application.mainClass)
    classpath = sourceSets["main"].runtimeClasspath
}

// Never let the server build reformat the model files it reads.
smithy {
    format.set(false)
}

sourceSets {
    main {
        smithy {
            srcDir(modelDir)
        }
    }
}

// Add generated Java files to the main sourceSet
afterEvaluate {
    val serverPath = smithy.getPluginProjectionPath(smithy.sourceProjection.get(), "java-server-codegen")
    sourceSets {
        main {
            java {
                srcDir(serverPath)
            }
        }
    }
}

tasks {
    compileJava {
        dependsOn(smithyBuild)
    }
}

// Helps Intellij IDE's discover smithy models
sourceSets {
    main {
        java {
            srcDir(modelDir)
        }
    }
}

repositories {
    mavenLocal()
    mavenCentral()
}
