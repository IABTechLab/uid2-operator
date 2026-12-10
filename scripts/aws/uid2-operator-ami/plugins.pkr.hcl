packer {
  required_plugins {
    amazon = {
      version = "= 1.8.4"
      source  = "github.com/hashicorp/amazon"
    }
    ansible = {
      version = "= 1.1.6"
      source = "github.com/hashicorp/ansible"
    }  
  }
}
