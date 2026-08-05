#!/bin/bash

# Allow overriding the version via environment variable
if [ -n "$DPSERVICE_VERSION" ]; then
    echo "$DPSERVICE_VERSION"
    exit 0
fi

# For non-tagged commits, this is a simple "vX.X.X-XX-gXXXXXXX"
# For dpservice-bin tagged commits, this is "vX.X.X"
# For dpservice-go tagged commits, this is "go/dpservice-go/vX.X.X-XX-gXXXXXXX"
GITVER=$(git describe --tags --always 2>/dev/null)

# The solution is to simply print the last item of an array created by splitting the Git version
if [ -z "$GITVER" ]; then
    echo "unknown version"
else
    ARRAY=(${GITVER//\// })
    echo ${ARRAY[*]: -1}
fi

# This script was modified to work with the local dev-container, where the git-directory is mounted into the container, 
# which results in ownership-conflicts. Which this workaround, this problem is solved enough to execute the test-scripts in the container.