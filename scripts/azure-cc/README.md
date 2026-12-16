# UID2 Operator - Azure Confidential Container package

## Generate Deployment Artifacts

From `scripts/azure-cc`, set `IMAGE` to the tagged operator image and `VERSION_NUMBER` to the release version, then run

```sh
IMAGE="$IMAGE" VERSION_NUMBER="$VERSION_NUMBER" OUTPUT_DIR=output MANIFEST_DIR=manifest bash ./deployment/generate-deployment-artifacts.sh
```

The script writes the deployment templates and parameter files to `output/`.
Register the digest in `manifest/azure-cc-operator-digest-<version>.txt` as the enclave ID in the admin portal.
Run the deployment commands below from `output/`.

## Deploy

Create a resource group for running the UID2 Operator
  
```
az group create -g {RESOURCE_GROUP_NAME} --location {LOCATION}
```

Once resource group is created, you can create the networking required. This is optional if you need to use your existing network. However it is recommended. 

```
az deployment group create --name vnet --resource-group ${RESOURCE_GROUP_NAME} --template-file vnet.json --parameters vnet.parameters.json
```

Now, create vault to store the operator key, and the identity to run operator.
Please set the `vaultName` and `operatorKeyValue` parameters in `vault.parameters.json` before running below command. 

```
az deployment group create --name vault --resource-group ${RESOURCE_GROUP_NAME} --template-file vault.json --parameters vault.parameters.json
```

Create the operator containers now. 
Please set the `vaultName` parameter in `operator.parameters.json` as the same as in `vault.parameters.json` before running below command. 
 
```
az deployment group create --name operator --resource-group ${RESOURCE_GROUP_NAME} --template-file operator.json --parameters operator.parameters.json
```

Since the operators are created in private subnet, we need a public IP. Copy the container IP of the created containers running operators to parameter `containerGroupIPs` in `gateway.parameters.json` and run

```
az deployment group create --name gateway --resource-group ${RESOURCE_GROUP_NAME} --template-file gateway.json --parameters gateway.parameters.json
```
