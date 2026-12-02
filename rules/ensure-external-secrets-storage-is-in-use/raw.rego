# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# deny workloads that doesn't support external service provider (secretProviderClass)
# reference - https://secrets-store-csi-driver.sigs.k8s.io/concepts.html
deny contains msga if {
	resources := input[_]

	# get volume paths for each resource
	volumes_path := get_volumes_path(resources)

	# get volumes for each resources
	volumes := object.get(resources, volumes_path, [])

	# A configured class must be a nonempty string.
	not has_external_secret_class(volumes)

	alert_message := sprintf("%s: %v is not using external secret storage", [resources.kind, resources.metadata.name])
	fixed_paths := external_secret_fix_paths(volumes, volumes_path)

	msga := {
		"alertMessage": alert_message,
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": fixed_paths,
		"alertObject": {"k8sApiObjects": [resources]},
	}
}

has_external_secret_class(volumes) if {
	some volume in volumes
	name := volume.csi.volumeAttributes.secretProviderClass
	is_string(name)
	name != ""
}

# Never patch an unrelated volume or assume index zero exists. When more
# than one candidate exists, one configured Secrets Store volume suffices.
external_secret_fix_paths(volumes, volumes_path) := paths if {
	indices := {i | volumes[i].csi.driver == "secrets-store.csi.k8s.io"}
	index := min(indices)
	paths := [{
		"path": sprintf("%s[%d].csi.volumeAttributes.secretProviderClass", [concat(".", volumes_path), index]),
		"value": "YOUR_VALUE",
	}]
} else := []

# get_volume_path - get resource volumes paths for {"Deployment","ReplicaSet","DaemonSet","StatefulSet","Job"}
get_volumes_path(resources) := result if {
	resources_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	resources_kinds[resources.kind]
	result = ["spec", "template", "spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "Pod"
get_volumes_path(resources) := result if {
	resources.kind == "Pod"
	result = ["spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "CronJob"
get_volumes_path(resources) := result if {
	resources.kind == "CronJob"
	result = ["spec", "jobTemplate", "spec", "template", "spec", "volumes"]
}
