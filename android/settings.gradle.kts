pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\.testing(\\..*)?")
                includeGroupByRegex("androidx(\\..*)?")
            }
        }
        mavenCentral {
            // Groups published by Google must only ever come from the Google
            // repository, so a look-alike on another repository cannot win.
            content {
                excludeGroupByRegex("com\\.android(\\..*)?")
                excludeGroupByRegex("androidx(\\..*)?")
            }
        }
        gradlePluginPortal {
            content {
                excludeGroupByRegex("com\\.android(\\..*)?")
                excludeGroupByRegex("androidx(\\..*)?")
            }
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\.testing(\\..*)?")
                includeGroupByRegex("androidx(\\..*)?")
                // Play Billing (flavor "play") pulls the small firebase-encoders libraries, published only here.
                includeGroup("com.google.firebase")
            }
        }
        mavenCentral {
            // Groups published by Google must only ever come from the Google
            // repository, so a look-alike on another repository cannot win.
            content {
                excludeGroupByRegex("com\\.android(\\..*)?")
                excludeGroupByRegex("androidx(\\..*)?")
                excludeGroup("com.google.firebase")
            }
        }
    }
}

rootProject.name = "pizzini-android"
include(":core")
include(":app")
