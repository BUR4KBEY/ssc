default:
    @just --list

# Build the ssc application into the build directory
build:
    mkdir -p build
    go build -o build/ssc .